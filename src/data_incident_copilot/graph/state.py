import operator
from typing import Annotated, Any, TypedDict


class IncidentGraphState(TypedDict, total=False):
    """Plain-primitive LangGraph state compatible with LANGGRAPH_STRICT_MSGPACK=true."""

    incident_id: str
    incident: dict[str, Any]

    # Parallel fan-in reducers (merged automatically after specialist superstep)
    specialist_findings: Annotated[list[dict[str, Any]], operator.add]
    node_trace: Annotated[list[dict[str, Any]], operator.add]
    input_tokens: Annotated[int, operator.add]
    output_tokens: Annotated[int, operator.add]

    # Planning, policy & HITL review loop state
    human_feedback: Annotated[list[str], operator.add]
    replan_count: int
    remediation_plan: dict[str, Any] | None
    risk_assessment: dict[str, Any] | None
    approved_by: str
    execution_receipt: dict[str, Any] | None
    final_status: str