import json
import re
import time
from datetime import UTC, datetime
from typing import Any, Literal

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, StateSnapshot, interrupt

from data_incident_copilot.config import settings
from data_incident_copilot.graph.llm import StructuredLLMClient, estimate_cost_usd
from data_incident_copilot.graph.state import IncidentGraphState
from data_incident_copilot.sandbox.executor import IdempotentActionExecutor, evaluate_risk_policy
from data_incident_copilot.sandbox.incidents import get_incident, search_runbooks
from data_incident_copilot.schemas import (
    ExecutionReceipt,
    HumanReviewDecision,
    IncidentAlert,
    RemediationPlan,
    RiskAssessment,
    SpecialistFinding,
    ThreadStatusResponse,
)

LOG_FORENSICS_PROMPT = """You are the Log Forensics Specialist on a Data Engineering incident response team.
Analyze the Airflow/dbt execution logs, error codes, row counts, and timestamps.
Return a SpecialistFinding with agent_name="log_forensics", exact log evidence lines, suspected_root_cause, and confidence (0.0-1.0).
Leave matched_runbook_ids empty."""

SQL_LINEAGE_PROMPT = """You are the SQL & Lineage Diff Specialist on a Data Engineering incident response team.
Inspect the SQL/dbt diff, recent commits, upstream tables, and downstream blast radius.
Watch specifically for:
- Fact-to-fact join fan-out (missing CTE pre-aggregation)
- Missing WHERE filters (e.g. bot_flag = 0)
- Upstream column renames / schema drift
- RBAC/grant issues vs SQL code defects
- Partition scope constraints (never suggest --full-refresh when historical partitions are immutable)
Return a SpecialistFinding with agent_name="sql_lineage", concrete code/lineage evidence, suspected_root_cause, and confidence (0.0-1.0).
Leave matched_runbook_ids empty."""

RUNBOOK_MATCHER_PROMPT = """You are the Runbook & Policy Specialist on a Data Engineering incident response team.
Compare the incident symptom and logs against the retrieved candidate runbooks.
Select the exact matching runbook_id(s) (e.g., RB-001 through RB-006) and summarize the prescribed remediation procedure.
Return a SpecialistFinding with agent_name="runbook_matcher", matched_runbook_ids populated, concrete evidence, suspected_root_cause, and confidence (0.0-1.0)."""

SYNTHESIZER_PROMPT = """You are the Principal Data Platform Incident Commander.
Synthesize the 3 parallel specialist findings (Log Forensics, SQL/Lineage, Runbook Matcher) and any human reviewer feedback into ONE actionable RemediationPlan.

Choose `action_type` strictly from:
- `open_dbt_pr`: SQL/dbt model code fixes (fan-out CTEs, column rename aliases, missing bot_flag filters)
- `apply_warehouse_grant`: Snowflake RBAC / 002003 schema or view permission grants
- `trigger_airflow_backfill`: Strictly date-scoped partition backfills (NEVER use --full-refresh on immutable partitions)
- `post_slack_advisory`: Low-risk P3 freshness/arrival delays requiring no code or warehouse mutation
- `disable_upstream_sync`: Emergency kill-switch for corrupted upstream ingestion

Rules:
1. If human reviewer feedback is provided, directly address every constraint in the revised plan.
2. Provide a concrete, copy-paste-ready `proposed_patch_or_command`, a read-only `verification_sql`, and a safe `rollback_plan`.
3. Never fabricate table names or error codes not present in the incident evidence."""


def _trace_entry(node: str, latency_ms: float, summary: str) -> dict[str, Any]:
    return {
        "node": node,
        "timestamp": datetime.now(UTC).isoformat(),
        "latency_ms": round(latency_ms, 2),
        "summary": summary,
    }


def _extract_keywords(incident: IncidentAlert) -> list[str]:
    text = f"{incident.title} {incident.symptom} {incident.airflow_logs} {incident.sql_diff}"
    return list(set(re.findall(r"[A-Za-z0-9_]{3,}", text)))


def build_incident_graph(
    llm: StructuredLLMClient,
    executor: IdempotentActionExecutor,
    checkpointer: Any = None,
    max_replan_attempts: int = settings.max_replan_attempts,
):
    """Build and compile the LangGraph 1.3 parallel multi-agent incident copilot."""

    async def load_incident(state: IncidentGraphState) -> dict[str, Any]:
        t0 = time.perf_counter()
        incident = get_incident(state["incident_id"])
        ms = (time.perf_counter() - t0) * 1000
        return {
            "incident": incident.model_dump(),
            "replan_count": state.get("replan_count", 0),
            "node_trace": [
                _trace_entry(
                    "load_incident",
                    ms,
                    f"Loaded {incident.incident_id} ({incident.severity}) on {incident.warehouse_table}",
                )
            ],
        }

    async def log_forensics(state: IncidentGraphState) -> dict[str, Any]:
        t0 = time.perf_counter()
        inc = IncidentAlert.model_validate(state["incident"])
        user_prompt = (
            f"Incident: {inc.incident_id} — {inc.title} ({inc.severity})\n"
            f"Pipeline: {inc.pipeline} | Table: {inc.warehouse_table}\n"
            f"Symptom: {inc.symptom}\n\n"
            f"Airflow / Execution Logs:\n{inc.airflow_logs}"
        )
        finding, in_tok, out_tok = await llm.parse_structured(
            LOG_FORENSICS_PROMPT, user_prompt, SpecialistFinding
        )
        finding.agent_name = "log_forensics"
        ms = (time.perf_counter() - t0) * 1000
        return {
            "specialist_findings": [finding.model_dump()],
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "node_trace": [
                _trace_entry(
                    "log_forensics",
                    ms,
                    f"Confidence {finding.confidence:.2f}: {finding.suspected_root_cause[:110]}",
                )
            ],
        }

    async def sql_lineage(state: IncidentGraphState) -> dict[str, Any]:
        t0 = time.perf_counter()
        inc = IncidentAlert.model_validate(state["incident"])
        user_prompt = (
            f"Incident: {inc.incident_id} — {inc.title} ({inc.severity})\n"
            f"Target Table: {inc.warehouse_table}\n"
            f"Upstream Tables: {', '.join(inc.upstream_tables)}\n"
            f"Downstream Consumers: {', '.join(inc.downstream_consumers)}\n"
            f"Affected Row Estimate: {inc.affected_row_estimate}\n"
            f"Recent Commits:\n{json.dumps(inc.recent_commits, indent=2)}\n\n"
            f"SQL / dbt Diff:\n{inc.sql_diff}"
        )
        finding, in_tok, out_tok = await llm.parse_structured(
            SQL_LINEAGE_PROMPT, user_prompt, SpecialistFinding
        )
        finding.agent_name = "sql_lineage"
        ms = (time.perf_counter() - t0) * 1000
        return {
            "specialist_findings": [finding.model_dump()],
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "node_trace": [
                _trace_entry(
                    "sql_lineage",
                    ms,
                    f"Confidence {finding.confidence:.2f}: {finding.suspected_root_cause[:110]}",
                )
            ],
        }

    async def runbook_matcher(state: IncidentGraphState) -> dict[str, Any]:
        t0 = time.perf_counter()
        inc = IncidentAlert.model_validate(state["incident"])
        candidates = search_runbooks(_extract_keywords(inc), top_k=3)
        user_prompt = (
            f"Incident: {inc.incident_id} — {inc.title} ({inc.severity})\n"
            f"Symptom: {inc.symptom}\n"
            f"Logs:\n{inc.airflow_logs}\n\n"
            f"Candidate Runbooks:\n{json.dumps(candidates, indent=2)}"
        )
        finding, in_tok, out_tok = await llm.parse_structured(
            RUNBOOK_MATCHER_PROMPT, user_prompt, SpecialistFinding
        )
        finding.agent_name = "runbook_matcher"
        ms = (time.perf_counter() - t0) * 1000
        rbs = ", ".join(finding.matched_runbook_ids) or "none"
        return {
            "specialist_findings": [finding.model_dump()],
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "node_trace": [
                _trace_entry(
                    "runbook_matcher",
                    ms,
                    f"Matched [{rbs}] (conf {finding.confidence:.2f}): {finding.summary[:90]}",
                )
            ],
        }

    async def synthesizer_planner(state: IncidentGraphState) -> dict[str, Any]:
        t0 = time.perf_counter()
        inc = IncidentAlert.model_validate(state["incident"])
        findings = state.get("specialist_findings", [])
        feedback = state.get("human_feedback", [])
        replan_num = state.get("replan_count", 0)

        feedback_block = (
            f"\n\nHuman Reviewer Feedback (Re-plan Attempt #{replan_num} — MUST address):\n"
            + "\n".join(f"- {fb}" for fb in feedback)
            if feedback
            else ""
        )

        user_prompt = (
            f"Incident Alert:\n{json.dumps(inc.model_dump(), indent=2)}\n\n"
            f"Specialist Findings:\n{json.dumps(findings, indent=2)}"
            f"{feedback_block}"
        )
        plan, in_tok, out_tok = await llm.parse_structured(
            SYNTHESIZER_PROMPT, user_prompt, RemediationPlan
        )
        ms = (time.perf_counter() - t0) * 1000
        return {
            "remediation_plan": plan.model_dump(),
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "node_trace": [
                _trace_entry(
                    "synthesizer_planner",
                    ms,
                    f"Planned '{plan.action_type}' on {plan.target_resource} (replan={replan_num})",
                )
            ],
        }

    async def risk_gate(
        state: IncidentGraphState,
    ) -> Command[Literal["execute_remediation", "human_approval"]]:
        t0 = time.perf_counter()
        inc = IncidentAlert.model_validate(state["incident"])
        plan = RemediationPlan.model_validate(state["remediation_plan"])
        assessment = evaluate_risk_policy(inc, plan)
        ms = (time.perf_counter() - t0) * 1000

        next_node: Literal["execute_remediation", "human_approval"] = (
            "human_approval" if assessment.requires_human_approval else "execute_remediation"
        )
        update: dict[str, Any] = {
            "risk_assessment": assessment.model_dump(),
            "node_trace": [
                _trace_entry(
                    "risk_gate",
                    ms,
                    f"Tier={assessment.risk_tier.upper()} | HITL={assessment.requires_human_approval} -> {next_node}",
                )
            ],
        }
        if not assessment.requires_human_approval:
            update["approved_by"] = "auto-policy(low-risk)"

        return Command(update=update, goto=next_node)

    async def human_approval(
        state: IncidentGraphState,
    ) -> Command[Literal["execute_remediation", "synthesizer_planner", "finalize_aborted"]]:
        # Pure payload construction before interrupt() — zero side effects before pause
        inc = IncidentAlert.model_validate(state["incident"])
        plan = RemediationPlan.model_validate(state["remediation_plan"])
        assessment = RiskAssessment.model_validate(state["risk_assessment"])
        replan_count = state.get("replan_count", 0)

        interrupt_payload = {
            "incident_id": inc.incident_id,
            "title": inc.title,
            "severity": inc.severity,
            "risk_tier": assessment.risk_tier,
            "policy_reasons": assessment.policy_reasons,
            "action_type": plan.action_type,
            "target_resource": plan.target_resource,
            "proposed_patch_or_command": plan.proposed_patch_or_command,
            "verification_sql": plan.verification_sql,
            "rollback_plan": plan.rollback_plan,
            "replan_count": replan_count,
            "max_replan_attempts": max_replan_attempts,
            "allowed_decisions": ["approve", "edit", "reject"],
        }

        raw_resume = interrupt(interrupt_payload)
        decision = HumanReviewDecision.model_validate(raw_resume)

        if decision.decision == "approve":
            return Command(
                update={
                    "approved_by": decision.reviewer,
                    "node_trace": [
                        _trace_entry(
                            "human_approval",
                            0.0,
                            f"APPROVED by {decision.reviewer}"
                            + (f": {decision.comment}" if decision.comment else ""),
                        )
                    ],
                },
                goto="execute_remediation",
            )

        if decision.decision == "edit":
            edited_patch = (decision.edited_patch_or_command or "").strip()
            if edited_patch:
                plan.proposed_patch_or_command = edited_patch
            updated_risk = evaluate_risk_policy(inc, plan)
            return Command(
                update={
                    "remediation_plan": plan.model_dump(),
                    "risk_assessment": updated_risk.model_dump(),
                    "approved_by": f"{decision.reviewer} (edited)",
                    "node_trace": [
                        _trace_entry(
                            "human_approval",
                            0.0,
                            f"EDITED & APPROVED by {decision.reviewer}: {decision.comment or 'updated patch/command'}",
                        )
                    ],
                },
                goto="execute_remediation",
            )

        # decision == "reject"
        feedback_msg = decision.comment.strip() or "Plan rejected by on-call reviewer; propose safer alternative."
        if replan_count < max_replan_attempts:
            return Command(
                update={
                    "replan_count": replan_count + 1,
                    "human_feedback": [f"[{decision.reviewer}] {feedback_msg}"],
                    "node_trace": [
                        _trace_entry(
                            "human_approval",
                            0.0,
                            f"REJECTED by {decision.reviewer} -> re-planning ({replan_count + 1}/{max_replan_attempts})",
                        )
                    ],
                },
                goto="synthesizer_planner",
            )

        return Command(
            update={
                "human_feedback": [f"[{decision.reviewer}] {feedback_msg}"],
                "node_trace": [
                    _trace_entry(
                        "human_approval",
                        0.0,
                        f"REJECTED by {decision.reviewer} -> max re-plans ({max_replan_attempts}) reached, aborting",
                    )
                ],
            },
            goto="finalize_aborted",
        )

    async def execute_remediation(
        state: IncidentGraphState,
        config: RunnableConfig,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        thread_id = str((config.get("configurable") or {}).get("thread_id", "unknown-thread"))
        inc = IncidentAlert.model_validate(state["incident"])
        plan = RemediationPlan.model_validate(state["remediation_plan"])
        approved_by = state.get("approved_by", "auto-policy")

        receipt = executor.execute(
            thread_id=thread_id,
            incident_id=inc.incident_id,
            plan=plan,
            approved_by=approved_by,
        )
        ms = (time.perf_counter() - t0) * 1000
        return {
            "execution_receipt": receipt.model_dump(),
            "final_status": "completed",
            "node_trace": [
                _trace_entry(
                    "execute_remediation",
                    ms,
                    f"{receipt.status.upper()} [{receipt.artifact_ref}] by {approved_by}",
                )
            ],
        }

    async def finalize_aborted(
        state: IncidentGraphState,
        config: RunnableConfig,
    ) -> dict[str, Any]:
        thread_id = str((config.get("configurable") or {}).get("thread_id", "unknown-thread"))
        inc = IncidentAlert.model_validate(state["incident"])
        plan = RemediationPlan.model_validate(state["remediation_plan"])
        now = datetime.now(UTC).isoformat()

        aborted_receipt = ExecutionReceipt(
            idempotency_key=f"{thread_id}:{inc.incident_id}:aborted",
            incident_id=inc.incident_id,
            thread_id=thread_id,
            action_type=plan.action_type,
            target_resource=plan.target_resource,
            status="aborted",
            executed_at=now,
            artifact_ref="NONE-ABORTED",
            details="Remediation aborted after human rejection; zero warehouse or pipeline mutations performed.",
        )
        return {
            "execution_receipt": aborted_receipt.model_dump(),
            "final_status": "aborted",
            "node_trace": [
                _trace_entry("finalize_aborted", 0.0, "Aborted cleanly with zero side effects.")
            ],
        }

    builder = StateGraph(IncidentGraphState)
    builder.add_node("load_incident", load_incident)
    builder.add_node("log_forensics", log_forensics)
    builder.add_node("sql_lineage", sql_lineage)
    builder.add_node("runbook_matcher", runbook_matcher)
    builder.add_node("synthesizer_planner", synthesizer_planner)
    builder.add_node("risk_gate", risk_gate)
    builder.add_node("human_approval", human_approval)
    builder.add_node("execute_remediation", execute_remediation)
    builder.add_node("finalize_aborted", finalize_aborted)

    # Parallel fan-out from load_incident -> 3 specialists, then fan-in -> synthesizer_planner
    builder.add_edge(START, "load_incident")
    builder.add_edge("load_incident", "log_forensics")
    builder.add_edge("load_incident", "sql_lineage")
    builder.add_edge("load_incident", "runbook_matcher")
    builder.add_edge(["log_forensics", "sql_lineage", "runbook_matcher"], "synthesizer_planner")
    builder.add_edge("synthesizer_planner", "risk_gate")
    builder.add_edge("execute_remediation", END)
    builder.add_edge("finalize_aborted", END)

    return builder.compile(checkpointer=checkpointer)


def snapshot_to_thread_status(
    thread_id: str,
    snapshot: StateSnapshot,
    model: str = settings.llm_model,
) -> ThreadStatusResponse:
    """Convert a LangGraph StateSnapshot into a typed ThreadStatusResponse."""
    values = snapshot.values or {}

    raw_interrupts = list(getattr(snapshot, "interrupts", ()) or ())
    if not raw_interrupts and getattr(snapshot, "tasks", None):
        for task in snapshot.tasks:
            raw_interrupts.extend(getattr(task, "interrupts", ()) or ())

    interrupt_payload: dict[str, Any] | None = None
    if raw_interrupts:
        val = getattr(raw_interrupts[0], "value", raw_interrupts[0])
        interrupt_payload = val if isinstance(val, dict) else {"payload": val}

    if interrupt_payload is not None:
        status: Literal["awaiting_approval", "completed", "aborted"] = "awaiting_approval"
    elif values.get("final_status") == "aborted":
        status = "aborted"
    else:
        status = "completed"

    in_tok = int(values.get("input_tokens", 0))
    out_tok = int(values.get("output_tokens", 0))

    return ThreadStatusResponse(
        thread_id=thread_id,
        incident_id=str(values.get("incident_id", "")),
        status=status,
        replan_count=int(values.get("replan_count", 0)),
        specialist_findings=[
            SpecialistFinding.model_validate(f) for f in values.get("specialist_findings", [])
        ],
        remediation_plan=(
            RemediationPlan.model_validate(values["remediation_plan"])
            if values.get("remediation_plan")
            else None
        ),
        risk_assessment=(
            RiskAssessment.model_validate(values["risk_assessment"])
            if values.get("risk_assessment")
            else None
        ),
        interrupt_payload=interrupt_payload,
        execution_receipt=(
            ExecutionReceipt.model_validate(values["execution_receipt"])
            if values.get("execution_receipt")
            else None
        ),
        node_trace=list(values.get("node_trace", [])),
        total_input_tokens=in_tok,
        total_output_tokens=out_tok,
        estimated_cost_usd=estimate_cost_usd(model, in_tok, out_tok),
    )