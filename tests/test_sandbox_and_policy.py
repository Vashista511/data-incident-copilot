from pathlib import Path

import pytest

from data_incident_copilot.sandbox.executor import IdempotentActionExecutor, evaluate_risk_policy
from data_incident_copilot.sandbox.incidents import get_incident, list_incidents, search_runbooks
from data_incident_copilot.schemas import RemediationPlan


def _sample_plan(action_type: str = "open_dbt_pr", cmd: str = "Fix CTE fan-out") -> RemediationPlan:
    return RemediationPlan(
        root_cause="Test root cause",
        impact_summary="Test impact",
        action_type=action_type,  # type: ignore[arg-type]
        target_resource="MARTS.MARKETING.MART_CHANNEL_ROAS",
        proposed_patch_or_command=cmd,
        verification_sql="SELECT COUNT(*) FROM MARTS.MARKETING.MART_CHANNEL_ROAS",
        rollback_plan="git revert HEAD",
        rationale="Restores pre-aggregated CTE grain.",
    )


def test_sandbox_catalog_and_runbook_matching() -> None:
    incidents = list_incidents()
    assert len(incidents) == 6
    inc = get_incident("inc-102")
    assert inc.severity == "P1"
    assert "002003" in inc.airflow_logs

    matches = search_runbooks(["002003", "role", "USAGE"])
    assert matches[0]["runbook_id"] == "RB-002"

    with pytest.raises(KeyError):
        get_incident("INC-999")


def test_risk_policy_forces_hitl_for_p1_mutations_and_destructive_flags() -> None:
    p1 = get_incident("INC-101")
    assess_p1 = evaluate_risk_policy(p1, _sample_plan("open_dbt_pr"))
    assert assess_p1.risk_tier == "high"
    assert assess_p1.requires_human_approval is True

    p3 = get_incident("INC-105")
    assess_low = evaluate_risk_policy(p3, _sample_plan("post_slack_advisory", "Post delay update"))
    assert assess_low.risk_tier == "low"
    assert assess_low.requires_human_approval is False

    # Even on a P3, a destructive directive must escalate to high risk + HITL
    assess_danger = evaluate_risk_policy(
        p3,
        _sample_plan("post_slack_advisory", "dbt run --full-refresh"),
    )
    assert assess_danger.risk_tier == "high"
    assert assess_danger.requires_human_approval is True


def test_idempotent_executor_blocks_duplicate_execution(tmp_path: Path) -> None:
    executor = IdempotentActionExecutor(db_path=tmp_path / "ledger.sqlite")
    plan = _sample_plan("trigger_airflow_backfill", "airflow dags backfill -s 2026-12-28 -e 2026-12-28")

    first = executor.execute(thread_id="thread-abc", incident_id="INC-106", plan=plan, approved_by="vashista")
    assert first.status == "executed"
    assert first.artifact_ref.startswith("AIRFLOW-RUN-INC-106-")

    # Re-executing the same thread + incident + action returns already_executed without duplicating rows
    second = executor.execute(thread_id="thread-abc", incident_id="INC-106", plan=plan, approved_by="vashista")
    assert second.status == "already_executed"
    assert second.artifact_ref == first.artifact_ref
    assert len(executor.list_receipts()) == 1