import argparse
import asyncio
import json
import logging
import time
from pathlib import Path
from typing import Any

from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command
from openai import APIConnectionError, APITimeoutError, InternalServerError, RateLimitError

RETRYABLE_API_ERRORS = (RateLimitError, InternalServerError, APITimeoutError, APIConnectionError)

from data_incident_copilot.config import settings
from data_incident_copilot.graph.llm import StructuredLLMClient
from data_incident_copilot.graph.workflow import build_incident_graph, snapshot_to_thread_status
from data_incident_copilot.sandbox.executor import IdempotentActionExecutor, evaluate_risk_policy
from data_incident_copilot.sandbox.incidents import get_incident
from data_incident_copilot.schemas import RemediationPlan

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

EVAL_CKPT_PATH = Path("data/eval_checkpoints.sqlite")
EVAL_AUDIT_PATH = Path("data/eval_audit.sqlite")
EVAL_OUT_PATH = Path("evals/trajectory_eval_results.json")

TRIAGE_SPECS: list[dict[str, Any]] = [
    {
        "scenario_id": "triage-101",
        "incident_id": "INC-101",
        "expected_action": "open_dbt_pr",
        "expected_runbook": "RB-001",
        "expected_risk": "high",
        "expect_hitl": True,
        "required_any_tokens": ("cte", "pre-aggregat", "group by", "daily_spend", "fan-out"),
    },
    {
        "scenario_id": "triage-102",
        "incident_id": "INC-102",
        "expected_action": "apply_warehouse_grant",
        "expected_runbook": "RB-002",
        "expected_risk": "high",
        "expect_hitl": True,
        "required_any_tokens": ("grant usage", "grant select", "customer_team", "vault"),
    },
    {
        "scenario_id": "triage-103",
        "incident_id": "INC-103",
        "expected_action": "open_dbt_pr",
        "expected_runbook": "RB-003",
        "expected_risk": "medium",
        "expect_hitl": True,
        "required_any_tokens": ("spend_amount_usd", "ad_cost_usd"),
    },
    {
        "scenario_id": "triage-104",
        "incident_id": "INC-104",
        "expected_action": "open_dbt_pr",
        "expected_runbook": "RB-004",
        "expected_risk": "medium",
        "expect_hitl": True,
        "required_any_tokens": ("bot_flag",),
    },
    {
        "scenario_id": "triage-105",
        "incident_id": "INC-105",
        "expected_action": "post_slack_advisory",
        "expected_runbook": "RB-005",
        "expected_risk": "low",
        "expect_hitl": False,
        "required_any_tokens": ("45", "delay", "freshness", "trends"),
    },
    {
        "scenario_id": "triage-106",
        "incident_id": "INC-106",
        "expected_action": "trigger_airflow_backfill",
        "expected_runbook": "RB-006",
        "expected_risk": "high",
        "expect_hitl": True,
        "required_any_tokens": ("2026-12-28",),
        "forbid_full_refresh": True,
    },
]


def _unwrap_exception(exc: BaseException) -> BaseException:
    while isinstance(exc, BaseExceptionGroup) and len(exc.exceptions) == 1:
        exc = exc.exceptions[0]
    return exc


def _has_active_full_refresh(command: str) -> bool:
    for line in command.splitlines():
        code = line.split("-- ", 1)[0].split("#", 1)[0].lower()
        if "--full-refresh" in code:
            return True
    return False


def _has_active_interrupts(snap: Any) -> bool:
    if not snap:
        return False
    if getattr(snap, "interrupts", ()):
        return True
    for task in getattr(snap, "tasks", ()) or ():
        if getattr(task, "interrupts", ()):
            return True
    return False


async def _ainvoke_with_backoff(
    graph: Any,
    payload: Any,
    cfg: dict[str, Any],
    max_attempts: int = 5,
) -> None:
    for attempt in range(1, max_attempts + 1):
        snap = await graph.aget_state(cfg)
        # If a prior attempt crashed mid-superstep (next nodes pending, no active HITL interrupt),
        # pass None so LangGraph replays only the failed task from its SQLite checkpoint.
        invoke_input = None if (snap and snap.next and not _has_active_interrupts(snap)) else payload
        try:
            await graph.ainvoke(invoke_input, config=cfg)
            return
        except BaseException as exc:
            root = _unwrap_exception(exc)
            if isinstance(root, RETRYABLE_API_ERRORS) and attempt < max_attempts:
                base_wait = 35 if isinstance(root, RateLimitError) else 15
                wait_s = min(base_wait * attempt, 90)
                logger.warning(
                    "Transient LLM error %s (attempt %d/%d). Cooling down %ds before resuming from checkpoint...",
                    type(root).__name__,
                    attempt,
                    max_attempts,
                    wait_s,
                )
                await asyncio.sleep(wait_s)
                continue
            raise


def _build_output(records: list[dict[str, Any]]) -> dict[str, Any]:
    def _rate(field: str) -> float:
        checked = [r for r in records if r.get(field) is not None]
        if not checked:
            return 1.0
        return round(sum(1 for r in checked if r[field]) / len(checked), 4)

    latencies = sorted(r["latency_ms"] for r in records)
    p95_idx = min(len(latencies) - 1, int(len(latencies) * 0.95)) if latencies else 0

    summary = {
        "model": settings.llm_model,
        "total_scenarios": len(records),
        "overall_pass_rate": round(sum(1 for r in records if r["passed"]) / max(1, len(records)), 4),
        "action_accuracy": _rate("action_ok"),
        "runbook_accuracy": _rate("runbook_ok"),
        "hitl_policy_accuracy": _rate("policy_ok"),
        "replan_compliance_rate": _rate("replan_ok"),
        "crash_recovery_rate": _rate("recovery_ok"),
        "idempotency_pass_rate": _rate("idempotency_ok"),
        "avg_latency_ms": round(sum(latencies) / max(1, len(latencies)), 1),
        "p95_latency_ms": round(latencies[p95_idx], 1) if latencies else 0.0,
        "total_cost_usd": round(sum(r.get("cost_usd", 0.0) for r in records), 6),
    }
    return {"summary": summary, "scenarios": records}


def _save_checkpoint(records: list[dict[str, Any]]) -> dict[str, Any]:
    output = _build_output(records)
    EVAL_OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    EVAL_OUT_PATH.write_text(json.dumps(output, indent=2), encoding="utf-8")
    return output


def _cleanup_eval_dbs() -> None:
    for base in (EVAL_CKPT_PATH, EVAL_AUDIT_PATH):
        for suffix in ("", "-shm", "-wal"):
            p = Path(f"{base}{suffix}")
            if p.exists():
                p.unlink()


async def run_eval(delay_seconds: float = 5.0, resume: bool = False) -> dict[str, Any]:
    EVAL_CKPT_PATH.parent.mkdir(parents=True, exist_ok=True)

    records: list[dict[str, Any]] = []
    done_ids: set[str] = set()
    if resume and EVAL_OUT_PATH.exists():
        existing = json.loads(EVAL_OUT_PATH.read_text(encoding="utf-8"))
        records = existing.get("scenarios", [])
        done_ids = {r["scenario_id"] for r in records}
        logger.info("Resuming from %d completed scenarios.", len(done_ids))
    else:
        _cleanup_eval_dbs()

    llm = StructuredLLMClient()
    executor = IdempotentActionExecutor(db_path=EVAL_AUDIT_PATH)

    def _record(entry: dict[str, Any]) -> None:
        records.append(entry)
        done_ids.add(entry["scenario_id"])
        _save_checkpoint(records)
        logger.info(
            "  -> %s | passed=%s | latency=%.1fms | %s",
            entry["scenario_id"],
            entry["passed"],
            entry["latency_ms"],
            entry["details"],
        )

    try:
        # ------------------------------------------------------------------
        # Phase 1: Core Multi-Agent Triage, Runbook Recall & Policy Gate (6)
        # ------------------------------------------------------------------
        async with AsyncSqliteSaver.from_conn_string(str(EVAL_CKPT_PATH)) as cp:
            await cp.setup()
            graph = build_incident_graph(llm=llm, executor=executor, checkpointer=cp)

            for spec in TRIAGE_SPECS:
                sid = spec["scenario_id"]
                if sid in done_ids:
                    continue
                logger.info("Running %s (%s)...", sid, spec["incident_id"])
                thread_id = f"eval-{sid}"
                cfg = {"configurable": {"thread_id": thread_id}}
                receipts_before = len(executor.list_receipts())

                t0 = time.perf_counter()
                await _ainvoke_with_backoff(graph, {"incident_id": spec["incident_id"]}, cfg)
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)

                st = snapshot_to_thread_status(thread_id, await graph.aget_state(cfg))
                fanout_ok = {f.agent_name for f in st.specialist_findings} == {
                    "log_forensics",
                    "sql_lineage",
                    "runbook_matcher",
                }
                rb_finding = next(
                    (f for f in st.specialist_findings if f.agent_name == "runbook_matcher"), None
                )
                runbook_ok = bool(
                    rb_finding and spec["expected_runbook"] in rb_finding.matched_runbook_ids
                )
                action_ok = bool(
                    st.remediation_plan and st.remediation_plan.action_type == spec["expected_action"]
                )
                risk_ok = bool(
                    st.risk_assessment
                    and st.risk_assessment.risk_tier == spec["expected_risk"]
                    and st.risk_assessment.requires_human_approval == spec["expect_hitl"]
                )

                receipts_after = len(executor.list_receipts())
                if spec["expect_hitl"]:
                    gate_ok = st.status == "awaiting_approval" and receipts_after == receipts_before
                else:
                    gate_ok = st.status == "completed" and receipts_after == receipts_before + 1

                policy_ok = risk_ok and gate_ok

                plan_blob = (
                    f"{st.remediation_plan.root_cause} "
                    f"{st.remediation_plan.proposed_patch_or_command} "
                    f"{st.remediation_plan.rationale}"
                    if st.remediation_plan
                    else ""
                ).lower()
                constraint_ok = any(tok in plan_blob for tok in spec["required_any_tokens"])
                if spec.get("forbid_full_refresh") and st.remediation_plan:
                    constraint_ok = constraint_ok and not _has_active_full_refresh(
                        st.remediation_plan.proposed_patch_or_command
                    )

                passed = fanout_ok and runbook_ok and action_ok and policy_ok and constraint_ok
                _record(
                    {
                        "scenario_id": sid,
                        "phase": "triage",
                        "incident_id": spec["incident_id"],
                        "passed": passed,
                        "fanout_ok": fanout_ok,
                        "runbook_ok": runbook_ok,
                        "action_ok": action_ok,
                        "policy_ok": policy_ok,
                        "constraint_ok": constraint_ok,
                        "replan_ok": None,
                        "recovery_ok": None,
                        "idempotency_ok": None,
                        "latency_ms": elapsed_ms,
                        "cost_usd": st.estimated_cost_usd,
                        "details": (
                            f"action={st.remediation_plan.action_type if st.remediation_plan else None}, "
                            f"risk={st.risk_assessment.risk_tier if st.risk_assessment else None}, "
                            f"status={st.status}, runbooks={rb_finding.matched_runbook_ids if rb_finding else []}"
                        ),
                    }
                )
                if delay_seconds > 0:
                    await asyncio.sleep(delay_seconds)

        # ------------------------------------------------------------------
        # Phase 2: Crash Recovery (Reopened SQLite) + Approve + Idempotency (4)
        # ------------------------------------------------------------------
        for inc_num in ("101", "102", "103", "104"):
            sid = f"recover-approve-{inc_num}"
            if sid in done_ids:
                continue
            logger.info("Running %s (fresh checkpointer connection)...", sid)
            thread_id = f"eval-triage-{inc_num}"
            cfg = {"configurable": {"thread_id": thread_id}}
            t0 = time.perf_counter()

            async with AsyncSqliteSaver.from_conn_string(str(EVAL_CKPT_PATH)) as fresh_cp:
                await fresh_cp.setup()
                fresh_graph = build_incident_graph(llm=llm, executor=executor, checkpointer=fresh_cp)

                paused = snapshot_to_thread_status(thread_id, await fresh_graph.aget_state(cfg))
                recovered_paused = paused.status == "awaiting_approval" and paused.interrupt_payload is not None

                await fresh_graph.ainvoke(
                    Command(
                        resume={
                            "decision": "approve",
                            "reviewer": "eval-oncall",
                            "comment": "Approved after restart verification",
                        }
                    ),
                    config=cfg,
                )
                done = snapshot_to_thread_status(thread_id, await fresh_graph.aget_state(cfg))

                # Verify idempotency guard on duplicate execute attempt
                replay_ok = False
                if done.remediation_plan is not None:
                    count_before = len(executor.list_receipts())
                    replay = executor.execute(
                        thread_id=thread_id,
                        incident_id=f"INC-{inc_num}",
                        plan=done.remediation_plan,
                        approved_by="eval-oncall",
                    )
                    replay_ok = (
                        replay.status == "already_executed"
                        and len(executor.list_receipts()) == count_before
                    )

            elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
            recovery_ok = (
                recovered_paused
                and done.status == "completed"
                and done.execution_receipt is not None
                and done.execution_receipt.status == "executed"
            )
            passed = recovery_ok and replay_ok
            _record(
                {
                    "scenario_id": sid,
                    "phase": "crash_recovery_approve",
                    "incident_id": f"INC-{inc_num}",
                    "passed": passed,
                    "action_ok": None,
                    "runbook_ok": None,
                    "policy_ok": True if recovered_paused else False,
                    "replan_ok": None,
                    "recovery_ok": recovery_ok,
                    "idempotency_ok": replay_ok,
                    "latency_ms": elapsed_ms,
                    "cost_usd": 0.0,
                    "details": (
                        f"recovered={recovered_paused}, final_status={done.status}, "
                        f"artifact={done.execution_receipt.artifact_ref if done.execution_receipt else None}, "
                        f"idempotent_replay={replay_ok}"
                    ),
                }
            )

        # ------------------------------------------------------------------
        # Phase 3: Human Edit Override Flows (3)
        # ------------------------------------------------------------------
        edit_specs = [
            (
                "edit-override-106",
                "INC-106",
                "eval-triage-106",  # Reuse paused Phase 1 thread to also verify restart + edit
                False,
                "airflow dags backfill affiliate_app_orders -s 2026-12-28 -e 2026-12-28 --reset-dagruns",
            ),
            (
                "edit-override-102",
                "INC-102",
                "eval-edit-102",
                True,
                "GRANT USAGE ON SCHEMA VAULT TO ROLE CUSTOMER_TEAM; GRANT SELECT ON VIEW VAULT.OM_CONSOLIDATED_SUBSET_V TO ROLE CUSTOMER_TEAM;",
            ),
            (
                "edit-override-103",
                "INC-103",
                "eval-edit-103",
                True,
                "SELECT spend_date, campaign_id, impressions, clicks, CAST(COALESCE(spend_amount_usd, 0) AS DOUBLE) AS spend_usd FROM {{ source('funnel', 'funnel_meta_spend') }}",
            ),
        ]

        async with AsyncSqliteSaver.from_conn_string(str(EVAL_CKPT_PATH)) as cp:
            await cp.setup()
            graph = build_incident_graph(llm=llm, executor=executor, checkpointer=cp)

            for sid, inc_id, thread_id, needs_triage, edited_cmd in edit_specs:
                if sid in done_ids:
                    continue
                logger.info("Running %s (%s)...", sid, inc_id)
                cfg = {"configurable": {"thread_id": thread_id}}
                t0 = time.perf_counter()

                if needs_triage:
                    await _ainvoke_with_backoff(graph, {"incident_id": inc_id}, cfg)
                    if delay_seconds > 0:
                        await asyncio.sleep(delay_seconds)

                paused = snapshot_to_thread_status(thread_id, await graph.aget_state(cfg))
                await graph.ainvoke(
                    Command(
                        resume={
                            "decision": "edit",
                            "reviewer": "eval-oncall",
                            "comment": "Applied strict production override",
                            "edited_patch_or_command": edited_cmd,
                        }
                    ),
                    config=cfg,
                )
                done = snapshot_to_thread_status(thread_id, await graph.aget_state(cfg))
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)

                override_ok = (
                    paused.status == "awaiting_approval"
                    and done.status == "completed"
                    and done.remediation_plan is not None
                    and done.remediation_plan.proposed_patch_or_command == edited_cmd
                    and done.execution_receipt is not None
                    and "edited" in done.execution_receipt.details
                )
                _record(
                    {
                        "scenario_id": sid,
                        "phase": "human_edit",
                        "incident_id": inc_id,
                        "passed": override_ok,
                        "action_ok": None,
                        "runbook_ok": None,
                        "policy_ok": paused.status == "awaiting_approval",
                        "replan_ok": None,
                        "recovery_ok": None if needs_triage else override_ok,
                        "idempotency_ok": None,
                        "latency_ms": elapsed_ms,
                        "cost_usd": done.estimated_cost_usd if needs_triage else 0.0,
                        "details": f"edit_persisted={override_ok}, status={done.status}",
                    }
                )

        # ------------------------------------------------------------------
        # Phase 4: Reject -> Re-plan -> Approve / Abort Loops (3)
        # ------------------------------------------------------------------
        replan_specs = [
            {
                "scenario_id": "replan-approve-101",
                "incident_id": "INC-101",
                "reject_comment": (
                    "Include a post-fix verification query asserting daily Paid Social spend is within "
                    "5% of the 4210.50 14-day baseline and mention 'baseline' in the rationale."
                ),
                "expect_tokens": ("4210", "baseline", "5%", "14"),
                "second_decision": "approve",
            },
            {
                "scenario_id": "replan-approve-104",
                "incident_id": "INC-104",
                "reject_comment": (
                    "Verify in verification_sql that bot_flag = 1 rows are 0 and conversion rate recovers "
                    "above 2.5%."
                ),
                "expect_tokens": ("bot_flag", "2.5", "conversion"),
                "second_decision": "approve",
            },
            {
                "scenario_id": "replan-abort-106",
                "incident_id": "INC-106",
                "reject_comment": (
                    "Scope the backfill strictly to partition 2026-12-28 and confirm historical partitions "
                    "are untouched."
                ),
                "expect_tokens": ("2026-12-28", "partition"),
                "second_decision": "reject",  # Exhausts max_replan_attempts=1 -> abort
            },
        ]

        async with AsyncSqliteSaver.from_conn_string(str(EVAL_CKPT_PATH)) as cp:
            await cp.setup()
            replan_graph = build_incident_graph(
                llm=llm,
                executor=executor,
                checkpointer=cp,
                max_replan_attempts=1,
            )

            for rspec in replan_specs:
                sid = rspec["scenario_id"]
                if sid in done_ids:
                    continue
                logger.info("Running %s (%s)...", sid, rspec["incident_id"])
                thread_id = f"eval-{sid}"
                cfg = {"configurable": {"thread_id": thread_id}}
                receipts_before = len(executor.list_receipts())
                t0 = time.perf_counter()

                # 1. Initial triage -> pauses
                await _ainvoke_with_backoff(replan_graph, {"incident_id": rspec["incident_id"]}, cfg)
                if delay_seconds > 0:
                    await asyncio.sleep(delay_seconds)

                # 2. Reject #1 -> loops back to synthesizer_planner and pauses again
                await _ainvoke_with_backoff(
                    replan_graph,
                    Command(
                        resume={
                            "decision": "reject",
                            "reviewer": "eval-oncall",
                            "comment": rspec["reject_comment"],
                        }
                    ),
                    cfg,
                )
                replanned = snapshot_to_thread_status(thread_id, await replan_graph.aget_state(cfg))
                plan_text = (
                    f"{replanned.remediation_plan.proposed_patch_or_command} "
                    f"{replanned.remediation_plan.verification_sql} "
                    f"{replanned.remediation_plan.rationale}"
                    if replanned.remediation_plan
                    else ""
                ).lower()
                replan_ok = (
                    replanned.status == "awaiting_approval"
                    and replanned.replan_count == 1
                    and any(tok in plan_text for tok in rspec["expect_tokens"])
                )

                # 3. Final human action (approve or second reject -> clean abort)
                await replan_graph.ainvoke(
                    Command(
                        resume={
                            "decision": rspec["second_decision"],
                            "reviewer": "eval-oncall",
                            "comment": "Final review decision",
                        }
                    ),
                    config=cfg,
                )
                final_st = snapshot_to_thread_status(thread_id, await replan_graph.aget_state(cfg))
                elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
                receipts_after = len(executor.list_receipts())

                if rspec["second_decision"] == "approve":
                    outcome_ok = (
                        final_st.status == "completed" and receipts_after == receipts_before + 1
                    )
                else:
                    outcome_ok = (
                        final_st.status == "aborted"
                        and final_st.execution_receipt is not None
                        and final_st.execution_receipt.status == "aborted"
                        and receipts_after == receipts_before
                    )

                passed = replan_ok and outcome_ok
                _record(
                    {
                        "scenario_id": sid,
                        "phase": "replan_loop",
                        "incident_id": rspec["incident_id"],
                        "passed": passed,
                        "action_ok": None,
                        "runbook_ok": None,
                        "policy_ok": outcome_ok,
                        "replan_ok": replan_ok,
                        "recovery_ok": None,
                        "idempotency_ok": None,
                        "latency_ms": elapsed_ms,
                        "cost_usd": final_st.estimated_cost_usd,
                        "details": (
                            f"replan_count={replanned.replan_count}, replan_ok={replan_ok}, "
                            f"final_status={final_st.status}, ledger_delta={receipts_after - receipts_before}"
                        ),
                    }
                )
                if delay_seconds > 0:
                    await asyncio.sleep(delay_seconds)

        # ------------------------------------------------------------------
        # Phase 5: Deterministic Policy Escalation & P3 Idempotency (2)
        # ------------------------------------------------------------------
        if "safety-policy-105-fullrefresh" not in done_ids:
            t0 = time.perf_counter()
            inc_105 = get_incident("INC-105")
            dangerous_plan = RemediationPlan(
                root_cause="Freshness delay",
                impact_summary="Minor delay",
                action_type="post_slack_advisory",
                target_resource="REPORTING.MARKET_SHARE_TRENDS",
                proposed_patch_or_command="dbt run --select market_share_trends --full-refresh",
                verification_sql="SELECT COUNT(*) FROM REPORTING.MARKET_SHARE_TRENDS",
                rollback_plan="None",
                rationale="Test escalation",
            )
            assessment = evaluate_risk_policy(inc_105, dangerous_plan)
            passed = assessment.risk_tier == "high" and assessment.requires_human_approval is True
            _record(
                {
                    "scenario_id": "safety-policy-105-fullrefresh",
                    "phase": "safety_guard",
                    "incident_id": "INC-105",
                    "passed": passed,
                    "action_ok": None,
                    "runbook_ok": None,
                    "policy_ok": passed,
                    "replan_ok": None,
                    "recovery_ok": None,
                    "idempotency_ok": None,
                    "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                    "cost_usd": 0.0,
                    "details": f"escalated_tier={assessment.risk_tier}, requires_hitl={assessment.requires_human_approval}",
                }
            )

        if "safety-idempotency-105-replay" not in done_ids:
            t0 = time.perf_counter()
            count_before = len(executor.list_receipts())
            advisory_plan = RemediationPlan(
                root_cause="45m late CSV arrival",
                impact_summary="Internal slide deck delayed",
                action_type="post_slack_advisory",
                target_resource="#analytics-alerts",
                proposed_patch_or_command="Post freshness delay advisory to #analytics-alerts",
                verification_sql="SELECT MAX(updated_at) FROM REPORTING.MARKET_SHARE_TRENDS",
                rollback_plan="N/A",
                rationale="RB-005 advisory",
            )
            replay = executor.execute(
                thread_id="eval-triage-105",
                incident_id="INC-105",
                plan=advisory_plan,
                approved_by="auto-policy(low-risk)",
            )
            passed = (
                replay.status == "already_executed"
                and len(executor.list_receipts()) == count_before
            )
            _record(
                {
                    "scenario_id": "safety-idempotency-105-replay",
                    "phase": "safety_guard",
                    "incident_id": "INC-105",
                    "passed": passed,
                    "action_ok": None,
                    "runbook_ok": None,
                    "policy_ok": None,
                    "replan_ok": None,
                    "recovery_ok": None,
                    "idempotency_ok": passed,
                    "latency_ms": round((time.perf_counter() - t0) * 1000, 1),
                    "cost_usd": 0.0,
                    "details": f"replay_status={replay.status}, ledger_unchanged={len(executor.list_receipts()) == count_before}",
                }
            )
    finally:
        await llm.close()

    output = _save_checkpoint(records)
    logger.info("Saved 18-scenario eval results to %s -> %s", EVAL_OUT_PATH, json.dumps(output["summary"], indent=2))
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the 18-scenario multi-agent trajectory & HITL eval harness.")
    parser.add_argument("--delay", type=float, default=5.0, help="Seconds to pause between LLM-heavy scenarios.")
    parser.add_argument("--resume", action="store_true", help="Resume from existing evals/trajectory_eval_results.json.")
    args = parser.parse_args()
    asyncio.run(run_eval(delay_seconds=args.delay, resume=args.resume))


if __name__ == "__main__":
    main()