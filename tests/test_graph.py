from pathlib import Path
from typing import TypeVar

from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command
from pydantic import BaseModel

from data_incident_copilot.graph.workflow import build_incident_graph, snapshot_to_thread_status
from data_incident_copilot.sandbox.executor import IdempotentActionExecutor
from data_incident_copilot.schemas import RemediationPlan, SpecialistFinding

T = TypeVar("T", bound=BaseModel)


class _StubLLM:
    """Deterministic stub for StructuredLLMClient covering parallel specialists and re-planning."""

    def __init__(self, action_type: str, target_resource: str, patch: str = "Fix query") -> None:
        self.action_type = action_type
        self.target_resource = target_resource
        self.patch = patch
        self.plan_calls = 0

    async def parse_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
    ) -> tuple[T, int, int]:
        if response_model is SpecialistFinding:
            if "Log Forensics" in system_prompt:
                finding = SpecialistFinding(
                    agent_name="log_forensics",
                    summary="Log anomaly confirmed.",
                    evidence=["ERROR line detected in logs"],
                    suspected_root_cause="Pipeline failure identified in logs.",
                    confidence=0.92,
                )
            elif "SQL & Lineage" in system_prompt:
                finding = SpecialistFinding(
                    agent_name="sql_lineage",
                    summary="Lineage and diff analyzed.",
                    evidence=["Upstream table checked"],
                    suspected_root_cause="Downstream impact scoped.",
                    confidence=0.89,
                )
            else:
                finding = SpecialistFinding(
                    agent_name="runbook_matcher",
                    summary="Matched canonical runbook.",
                    evidence=["Matched RB pattern"],
                    suspected_root_cause="Standard runbook procedure applies.",
                    confidence=0.95,
                    matched_runbook_ids=["RB-001"],
                )
            return finding, 120, 40  # type: ignore[return-value]

        self.plan_calls += 1
        revised_patch = (
            f"{self.patch} --partition 2026-12-28 (revised #{self.plan_calls})"
            if "Human Reviewer Feedback" in user_prompt
            else self.patch
        )
        plan = RemediationPlan(
            root_cause="Synthesized root cause from all 3 specialists.",
            impact_summary="Scoped blast radius.",
            action_type=self.action_type,  # type: ignore[arg-type]
            target_resource=self.target_resource,
            proposed_patch_or_command=revised_patch,
            verification_sql="SELECT COUNT(*) FROM target_table",
            rollback_plan="Revert change cleanly.",
            rationale="Follows runbook and minimizes blast radius.",
        )
        return plan, 300, 110  # type: ignore[return-value]


async def test_low_risk_p3_incident_auto_executes_without_interrupt(tmp_path: Path) -> None:
    ckpt_path = tmp_path / "ckpt_low.sqlite"
    executor = IdempotentActionExecutor(db_path=tmp_path / "audit_low.sqlite")
    llm = _StubLLM("post_slack_advisory", "#analytics-alerts", "Post 45m freshness delay advisory")

    async with AsyncSqliteSaver.from_conn_string(str(ckpt_path)) as checkpointer:
        await checkpointer.setup()
        graph = build_incident_graph(llm=llm, executor=executor, checkpointer=checkpointer)
        cfg = {"configurable": {"thread_id": "thr-low-105"}}

        await graph.ainvoke({"incident_id": "INC-105"}, config=cfg)
        snap = await graph.aget_state(cfg)
        status = snapshot_to_thread_status("thr-low-105", snap)

        assert status.status == "completed"
        assert status.interrupt_payload is None
        assert len(status.specialist_findings) == 3
        assert {f.agent_name for f in status.specialist_findings} == {
            "log_forensics",
            "sql_lineage",
            "runbook_matcher",
        }
        assert status.risk_assessment is not None
        assert status.risk_assessment.risk_tier == "low"
        assert status.execution_receipt is not None
        assert status.execution_receipt.status == "executed"
        assert "auto-policy" in status.execution_receipt.details
        assert status.total_input_tokens == 660
        assert status.total_output_tokens == 230


async def test_high_risk_p1_interrupts_recovers_after_restart_and_approves(tmp_path: Path) -> None:
    ckpt_path = tmp_path / "ckpt_p1.sqlite"
    audit_path = tmp_path / "audit_p1.sqlite"
    cfg = {"configurable": {"thread_id": "thr-p1-101"}}

    # Process 1: Start triage -> pauses at human_approval interrupt, then process shuts down
    executor_1 = IdempotentActionExecutor(db_path=audit_path)
    llm_1 = _StubLLM("open_dbt_pr", "MARTS.MARKETING.MART_CHANNEL_ROAS", "Restore CTE pre-aggregation")
    async with AsyncSqliteSaver.from_conn_string(str(ckpt_path)) as cp1:
        await cp1.setup()
        g1 = build_incident_graph(llm=llm_1, executor=executor_1, checkpointer=cp1)
        await g1.ainvoke({"incident_id": "INC-101"}, config=cfg)
        snap1 = await g1.aget_state(cfg)
        paused = snapshot_to_thread_status("thr-p1-101", snap1)

        assert paused.status == "awaiting_approval"
        assert paused.interrupt_payload is not None
        assert paused.interrupt_payload["risk_tier"] == "high"
        assert paused.execution_receipt is None
        assert len(executor_1.list_receipts()) == 0

    # Process 2: Brand-new checkpointer + graph instance resumes persisted SQLite thread
    executor_2 = IdempotentActionExecutor(db_path=audit_path)
    llm_2 = _StubLLM("open_dbt_pr", "MARTS.MARKETING.MART_CHANNEL_ROAS", "Restore CTE pre-aggregation")
    async with AsyncSqliteSaver.from_conn_string(str(ckpt_path)) as cp2:
        await cp2.setup()
        g2 = build_incident_graph(llm=llm_2, executor=executor_2, checkpointer=cp2)
        await g2.ainvoke(
            Command(resume={"decision": "approve", "reviewer": "vashista", "comment": "LGTM"}),
            config=cfg,
        )
        snap2 = await g2.aget_state(cfg)
        done = snapshot_to_thread_status("thr-p1-101", snap2)

        assert done.status == "completed"
        assert done.interrupt_payload is None
        assert done.execution_receipt is not None
        assert done.execution_receipt.status == "executed"
        assert "vashista" in done.execution_receipt.details
        assert len(executor_2.list_receipts()) == 1


async def test_human_edit_replaces_patch_before_execution(tmp_path: Path) -> None:
    ckpt_path = tmp_path / "ckpt_edit.sqlite"
    executor = IdempotentActionExecutor(db_path=tmp_path / "audit_edit.sqlite")
    llm = _StubLLM(
        "apply_warehouse_grant",
        "VAULT.OM_CONSOLIDATED_SUBSET_V",
        "GRANT ALL ON SCHEMA VAULT TO ROLE CUSTOMER_TEAM;",
    )
    cfg = {"configurable": {"thread_id": "thr-edit-102"}}

    async with AsyncSqliteSaver.from_conn_string(str(ckpt_path)) as cp:
        await cp.setup()
        graph = build_incident_graph(llm=llm, executor=executor, checkpointer=cp)

        await graph.ainvoke({"incident_id": "INC-102"}, config=cfg)
        edited_sql = "GRANT USAGE ON SCHEMA VAULT TO ROLE CUSTOMER_TEAM; GRANT SELECT ON VIEW VAULT.OM_CONSOLIDATED_SUBSET_V TO ROLE CUSTOMER_TEAM;"
        await graph.ainvoke(
            Command(
                resume={
                    "decision": "edit",
                    "reviewer": "vashista",
                    "comment": "Enforce least privilege instead of GRANT ALL",
                    "edited_patch_or_command": edited_sql,
                }
            ),
            config=cfg,
        )
        snap = await graph.aget_state(cfg)
        done = snapshot_to_thread_status("thr-edit-102", snap)

        assert done.status == "completed"
        assert done.remediation_plan is not None
        assert done.remediation_plan.proposed_patch_or_command == edited_sql
        assert done.execution_receipt is not None
        assert "edited" in done.execution_receipt.details


async def test_human_reject_replans_then_aborts_cleanly_at_budget(tmp_path: Path) -> None:
    ckpt_path = tmp_path / "ckpt_reject.sqlite"
    executor = IdempotentActionExecutor(db_path=tmp_path / "audit_reject.sqlite")
    llm = _StubLLM(
        "trigger_airflow_backfill",
        "MARTS.AFFILIATE.FACT_AFFILIATE_ORDERS",
        "dbt run --full-refresh",
    )
    cfg = {"configurable": {"thread_id": "thr-reject-106"}}

    async with AsyncSqliteSaver.from_conn_string(str(ckpt_path)) as cp:
        await cp.setup()
        graph = build_incident_graph(
            llm=llm,
            executor=executor,
            checkpointer=cp,
            max_replan_attempts=1,
        )

        # Initial run pauses at human_approval
        await graph.ainvoke({"incident_id": "INC-106"}, config=cfg)
        assert llm.plan_calls == 1

        # Reject #1 -> loops back to synthesizer_planner (replan_count=1) and pauses again
        await graph.ainvoke(
            Command(
                resume={
                    "decision": "reject",
                    "reviewer": "vashista",
                    "comment": "Never use --full-refresh; scope strictly to 2026-12-28.",
                }
            ),
            config=cfg,
        )
        snap_replan = await graph.aget_state(cfg)
        st_replan = snapshot_to_thread_status("thr-reject-106", snap_replan)
        assert st_replan.status == "awaiting_approval"
        assert st_replan.replan_count == 1
        assert llm.plan_calls == 2
        assert st_replan.remediation_plan is not None
        assert "2026-12-28" in st_replan.remediation_plan.proposed_patch_or_command

        # Reject #2 -> exhausts max_replan_attempts=1 -> aborts cleanly with zero side effects
        await graph.ainvoke(
            Command(resume={"decision": "reject", "reviewer": "vashista", "comment": "Hold off until partner confirms."}),
            config=cfg,
        )
        snap_abort = await graph.aget_state(cfg)
        st_abort = snapshot_to_thread_status("thr-reject-106", snap_abort)
        assert st_abort.status == "aborted"
        assert st_abort.execution_receipt is not None
        assert st_abort.execution_receipt.status == "aborted"
        assert len(executor.list_receipts()) == 0