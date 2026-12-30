from pathlib import Path
from typing import TypeVar

from fastapi.testclient import TestClient
from pydantic import BaseModel

from data_incident_copilot.api.main import create_app
from data_incident_copilot.schemas import RemediationPlan, SpecialistFinding

T = TypeVar("T", bound=BaseModel)


class _APIStubLLM:
    def __init__(self, action_by_incident: dict[str, tuple[str, str]]) -> None:
        self.action_by_incident = action_by_incident

    async def parse_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
    ) -> tuple[T, int, int]:
        if response_model is SpecialistFinding:
            agent_name = (
                "log_forensics"
                if "Log Forensics" in system_prompt
                else ("sql_lineage" if "SQL & Lineage" in system_prompt else "runbook_matcher")
            )
            return (
                SpecialistFinding(
                    agent_name=agent_name,  # type: ignore[arg-type]
                    summary=f"{agent_name} completed analysis.",
                    evidence=["Verified incident evidence"],
                    suspected_root_cause="Confirmed pipeline issue.",
                    confidence=0.91,
                    matched_runbook_ids=["RB-001"] if agent_name == "runbook_matcher" else [],
                ),
                100,
                35,
            )  # type: ignore[return-value]

        action_type, target = ("open_dbt_pr", "MARTS.MARKETING.MART_CHANNEL_ROAS")
        for inc_id, pair in self.action_by_incident.items():
            if inc_id in user_prompt:
                action_type, target = pair
                break

        return (
            RemediationPlan(
                root_cause="Synthesized root cause.",
                impact_summary="Scoped pipeline impact.",
                action_type=action_type,  # type: ignore[arg-type]
                target_resource=target,
                proposed_patch_or_command="Initial proposed remediation command",
                verification_sql="SELECT COUNT(*) FROM target_table",
                rollback_plan="Revert change",
                rationale="Follows matched runbook.",
            ),
            250,
            90,
        )  # type: ignore[return-value]


def _make_test_app(tmp_path: Path):
    stub = _APIStubLLM(
        {
            "INC-105": ("post_slack_advisory", "#analytics-alerts"),
            "INC-101": ("open_dbt_pr", "MARTS.MARKETING.MART_CHANNEL_ROAS"),
            "INC-106": ("trigger_airflow_backfill", "MARTS.AFFILIATE.FACT_AFFILIATE_ORDERS"),
        }
    )
    return create_app(
        llm=stub,
        checkpoint_db_path=tmp_path / "api_ckpt.sqlite",
        audit_db_path=tmp_path / "api_audit.sqlite",
        max_replan_attempts=1,
    )


def test_health_incidents_ui_and_low_risk_auto_triage(tmp_path: Path) -> None:
    app = _make_test_app(tmp_path)
    with TestClient(app) as client:
        assert client.get("/health").json()["status"] == "ok"
        assert len(client.get("/incidents").json()) == 6
        assert "data-incident-copilot" in client.get("/").text
        assert "available" in client.get("/benchmarks").json()

        # Low-risk P3 auto-executes without pausing
        res = client.post("/triage", json={"incident_id": "INC-105", "thread_id": "api-low-105"})
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "completed"
        assert body["risk_assessment"]["risk_tier"] == "low"
        assert body["execution_receipt"]["status"] == "executed"

        # Persisted receipt shows up in audit ledger
        receipts = client.get("/receipts").json()
        assert len(receipts) == 1
        assert receipts[0]["incident_id"] == "INC-105"


def test_sse_stream_pause_edit_resume_and_409_guard(tmp_path: Path) -> None:
    app = _make_test_app(tmp_path)
    with TestClient(app) as client:
        # 1. Start P1 triage over SSE -> streams nodes and pauses at interrupt
        with client.stream(
            "POST",
            "/triage/stream",
            json={"incident_id": "INC-101", "thread_id": "api-p1-101"},
        ) as resp:
            assert resp.status_code == 200
            raw_sse = "".join(resp.iter_text())

        assert "event: started" in raw_sse
        assert "event: node" in raw_sse
        assert "event: interrupt" in raw_sse
        assert "event: complete" in raw_sse

        # 2. Fetch persisted paused state from SQLite
        paused = client.get("/threads/api-p1-101").json()
        assert paused["status"] == "awaiting_approval"
        assert paused["interrupt_payload"]["risk_tier"] == "high"

        # 3. Resume with human Edit
        edited = client.post(
            "/threads/api-p1-101/resume",
            json={
                "decision": "edit",
                "reviewer": "vashista",
                "comment": "Pre-aggregate spend & orders in CTEs",
                "edited_patch_or_command": "WITH daily_spend AS (...) SELECT ...",
            },
        )
        assert edited.status_code == 200
        done = edited.json()
        assert done["status"] == "completed"
        assert done["remediation_plan"]["proposed_patch_or_command"] == "WITH daily_spend AS (...) SELECT ..."
        assert done["execution_receipt"]["status"] == "executed"

        # 4. Resuming an already completed thread returns 409 Conflict
        dup = client.post(
            "/threads/api-p1-101/resume",
            json={"decision": "approve", "reviewer": "vashista"},
        )
        assert dup.status_code == 409


def test_reject_replan_then_abort_via_api(tmp_path: Path) -> None:
    app = _make_test_app(tmp_path)
    with TestClient(app) as client:
        start = client.post("/triage", json={"incident_id": "INC-106", "thread_id": "api-rej-106"})
        assert start.json()["status"] == "awaiting_approval"

        # Reject #1 -> re-plans (replan_count=1) and pauses again
        r1 = client.post(
            "/threads/api-rej-106/resume",
            json={"decision": "reject", "reviewer": "vashista", "comment": "Scope to 2026-12-28 only"},
        )
        assert r1.status_code == 200
        assert r1.json()["status"] == "awaiting_approval"
        assert r1.json()["replan_count"] == 1

        # Reject #2 -> exhausts max_replan_attempts=1 -> aborts cleanly
        r2 = client.post(
            "/threads/api-rej-106/resume",
            json={"decision": "reject", "reviewer": "vashista", "comment": "Abort for now"},
        )
        assert r2.status_code == 200
        assert r2.json()["status"] == "aborted"
        assert r2.json()["execution_receipt"]["status"] == "aborted"
        assert client.get("/receipts").json() == []