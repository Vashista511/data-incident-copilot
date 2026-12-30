import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from data_incident_copilot.config import settings
from data_incident_copilot.schemas import (
    ExecutionReceipt,
    IncidentAlert,
    RemediationPlan,
    RiskAssessment,
)

HIGH_RISK_ACTIONS = {"apply_warehouse_grant", "disable_upstream_sync", "trigger_airflow_backfill"}
MEDIUM_RISK_ACTIONS = {"open_dbt_pr"}
DANGEROUS_COMMAND_TOKENS = ("--full-refresh", "drop table", "truncate ", "delete from")


def evaluate_risk_policy(incident: IncidentAlert, plan: RemediationPlan) -> RiskAssessment:
    """Deterministic policy engine deciding risk tier and mandatory HITL approval."""
    reasons: list[str] = []
    cmd_lower = plan.proposed_patch_or_command.lower()

    if any(tok in cmd_lower for tok in DANGEROUS_COMMAND_TOKENS):
        reasons.append("Proposed command contains high-blast-radius or destructive directive.")
        return RiskAssessment(risk_tier="high", requires_human_approval=True, policy_reasons=reasons)

    if plan.action_type in HIGH_RISK_ACTIONS:
        reasons.append(f"Action '{plan.action_type}' mutates warehouse permissions, syncs, or partitions.")
        if incident.severity == "P1":
            reasons.append("P1 production incident requires on-call engineer sign-off.")
        return RiskAssessment(risk_tier="high", requires_human_approval=True, policy_reasons=reasons)

    if plan.action_type in MEDIUM_RISK_ACTIONS or incident.severity in ("P1", "P2"):
        reasons.append(
            f"Action '{plan.action_type}' on {incident.severity} incident ({incident.warehouse_table}) requires review."
        )
        tier = "high" if incident.severity == "P1" else "medium"
        return RiskAssessment(risk_tier=tier, requires_human_approval=True, policy_reasons=reasons)

    # Low-risk read-only advisory on P3 incident can auto-execute without blocking on human approval
    reasons.append("Low-risk advisory action on P3 incident; eligible for automated execution.")
    return RiskAssessment(risk_tier="low", requires_human_approval=False, policy_reasons=reasons)


class IdempotentActionExecutor:
    """Simulated production remediation executor backed by a SQLite idempotency ledger."""

    def __init__(self, db_path: Path = settings.audit_db_path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as con:
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS execution_ledger (
                    idempotency_key TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    thread_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    target_resource TEXT NOT NULL,
                    status TEXT NOT NULL,
                    executed_at TEXT NOT NULL,
                    artifact_ref TEXT NOT NULL,
                    details TEXT NOT NULL
                )
                """
            )
            con.commit()

    def execute(
        self,
        thread_id: str,
        incident_id: str,
        plan: RemediationPlan,
        approved_by: str,
    ) -> ExecutionReceipt:
        idempotency_key = f"{thread_id}:{incident_id}:{plan.action_type}"

        with sqlite3.connect(self.db_path) as con:
            existing = con.execute(
                """
                SELECT idempotency_key, incident_id, thread_id, action_type, target_resource,
                       executed_at, artifact_ref, details
                FROM execution_ledger
                WHERE idempotency_key = ?
                """,
                (idempotency_key,),
            ).fetchone()

            if existing is not None:
                return ExecutionReceipt(
                    idempotency_key=existing[0],
                    incident_id=existing[1],
                    thread_id=existing[2],
                    action_type=existing[3],
                    target_resource=existing[4],
                    status="already_executed",
                    executed_at=existing[5],
                    artifact_ref=existing[6],
                    details=f"Idempotency guard prevented duplicate execution. Original: {existing[7]}",
                )

            now = datetime.now(UTC).isoformat()
            artifact_prefix = {
                "open_dbt_pr": "PR-dbt",
                "trigger_airflow_backfill": "AIRFLOW-RUN",
                "apply_warehouse_grant": "SF-GRANT",
                "post_slack_advisory": "SLACK-MSG",
                "disable_upstream_sync": "SYNC-PAUSE",
            }[plan.action_type]
            artifact_ref = f"{artifact_prefix}-{incident_id}-{thread_id[:6]}"
            details = (
                f"Executed {plan.action_type} against {plan.target_resource} "
                f"(authorized by: {approved_by})."
            )

            con.execute(
                """
                INSERT INTO execution_ledger (
                    idempotency_key, incident_id, thread_id, action_type, target_resource,
                    status, executed_at, artifact_ref, details
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    idempotency_key,
                    incident_id,
                    thread_id,
                    plan.action_type,
                    plan.target_resource,
                    "executed",
                    now,
                    artifact_ref,
                    details,
                ),
            )
            con.commit()

            return ExecutionReceipt(
                idempotency_key=idempotency_key,
                incident_id=incident_id,
                thread_id=thread_id,
                action_type=plan.action_type,
                target_resource=plan.target_resource,
                status="executed",
                executed_at=now,
                artifact_ref=artifact_ref,
                details=details,
            )

    def list_receipts(self) -> list[ExecutionReceipt]:
        with sqlite3.connect(self.db_path) as con:
            rows = con.execute(
                """
                SELECT idempotency_key, incident_id, thread_id, action_type, target_resource,
                       status, executed_at, artifact_ref, details
                FROM execution_ledger
                ORDER BY executed_at DESC
                """
            ).fetchall()
        return [
            ExecutionReceipt(
                idempotency_key=r[0],
                incident_id=r[1],
                thread_id=r[2],
                action_type=r[3],
                target_resource=r[4],
                status=r[5],
                executed_at=r[6],
                artifact_ref=r[7],
                details=r[8],
            )
            for r in rows
        ]