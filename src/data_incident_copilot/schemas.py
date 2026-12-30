from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["P1", "P2", "P3"]
RiskTier = Literal["low", "medium", "high"]
ActionType = Literal[
    "post_slack_advisory",
    "open_dbt_pr",
    "trigger_airflow_backfill",
    "apply_warehouse_grant",
    "disable_upstream_sync",
]
HumanDecisionType = Literal["approve", "edit", "reject"]


class IncidentAlert(BaseModel):
    incident_id: str
    title: str
    severity: Severity
    pipeline: str
    warehouse_table: str
    detected_at: str
    symptom: str
    recent_commits: list[dict[str, str]] = Field(default_factory=list)
    airflow_logs: str
    sql_diff: str
    upstream_tables: list[str] = Field(default_factory=list)
    downstream_consumers: list[str] = Field(default_factory=list)
    affected_row_estimate: int = 0


class SpecialistFinding(BaseModel):
    agent_name: Literal["log_forensics", "sql_lineage", "runbook_matcher"]
    summary: str
    evidence: list[str] = Field(default_factory=list)
    suspected_root_cause: str
    confidence: float = Field(ge=0.0, le=1.0)
    matched_runbook_ids: list[str] = Field(default_factory=list)


class RemediationPlan(BaseModel):
    root_cause: str
    impact_summary: str
    action_type: ActionType
    target_resource: str
    proposed_patch_or_command: str
    verification_sql: str
    rollback_plan: str
    rationale: str


class RiskAssessment(BaseModel):
    risk_tier: RiskTier
    requires_human_approval: bool
    policy_reasons: list[str] = Field(default_factory=list)


class HumanReviewDecision(BaseModel):
    decision: HumanDecisionType
    reviewer: str = "oncall-engineer"
    comment: str = ""
    edited_patch_or_command: str | None = None


class ExecutionReceipt(BaseModel):
    idempotency_key: str
    incident_id: str
    thread_id: str
    action_type: ActionType
    target_resource: str
    status: Literal["executed", "already_executed", "aborted"]
    executed_at: str
    artifact_ref: str
    details: str


class TriageStartRequest(BaseModel):
    incident_id: str
    thread_id: str | None = None


class ResumeRequest(BaseModel):
    decision: HumanDecisionType
    reviewer: str = "oncall-engineer"
    comment: str = ""
    edited_patch_or_command: str | None = None


class ThreadStatusResponse(BaseModel):
    thread_id: str
    incident_id: str
    status: Literal["awaiting_approval", "completed", "aborted"]
    replan_count: int = 0
    specialist_findings: list[SpecialistFinding] = Field(default_factory=list)
    remediation_plan: RemediationPlan | None = None
    risk_assessment: RiskAssessment | None = None
    interrupt_payload: dict[str, Any] | None = None
    execution_receipt: ExecutionReceipt | None = None
    node_trace: list[dict[str, Any]] = Field(default_factory=list)
    total_input_tokens: int = 0
    total_output_tokens: int = 0
    estimated_cost_usd: float = 0.0