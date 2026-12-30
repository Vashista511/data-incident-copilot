import json
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command
from openai import APIStatusError

from data_incident_copilot.config import settings
from data_incident_copilot.graph.llm import StructuredLLMClient
from data_incident_copilot.graph.workflow import build_incident_graph, snapshot_to_thread_status
from data_incident_copilot.sandbox.executor import IdempotentActionExecutor
from data_incident_copilot.sandbox.incidents import get_incident, list_incidents
from data_incident_copilot.schemas import (
    ExecutionReceipt,
    IncidentAlert,
    ResumeRequest,
    ThreadStatusResponse,
    TriageStartRequest,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).parent / "static"
EVALS_DIR = Path("evals")


def _unwrap_exception(exc: BaseException) -> BaseException:
    while isinstance(exc, BaseExceptionGroup) and len(exc.exceptions) == 1:
        exc = exc.exceptions[0]
    return exc


def _sse_event(event: str, payload: Any) -> str:
    return f"event: {event}\ndata: {json.dumps(payload, default=str)}\n\n"


def _extract_interrupt_value(raw_interrupts: Any) -> dict[str, Any]:
    if isinstance(raw_interrupts, (list, tuple)) and raw_interrupts:
        first = raw_interrupts[0]
        val = getattr(first, "value", first)
        return val if isinstance(val, dict) else {"payload": val}
    if isinstance(raw_interrupts, dict):
        return raw_interrupts
    return {"payload": str(raw_interrupts)}


def create_app(
    llm: Any | None = None,
    checkpoint_db_path: Path | None = None,
    audit_db_path: Path | None = None,
    max_replan_attempts: int | None = None,
) -> FastAPI:
    ckpt_path = Path(checkpoint_db_path or settings.checkpoint_db_path)
    ledger_path = Path(audit_db_path or settings.audit_db_path)
    replan_limit = (
        settings.max_replan_attempts if max_replan_attempts is None else max_replan_attempts
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        ckpt_path.parent.mkdir(parents=True, exist_ok=True)
        ledger_path.parent.mkdir(parents=True, exist_ok=True)

        owns_llm = llm is None
        llm_client = llm or StructuredLLMClient()
        executor = IdempotentActionExecutor(db_path=ledger_path)

        async with AsyncSqliteSaver.from_conn_string(str(ckpt_path)) as checkpointer:
            await checkpointer.setup()
            graph = build_incident_graph(
                llm=llm_client,
                executor=executor,
                checkpointer=checkpointer,
                max_replan_attempts=replan_limit,
            )
            app.state.graph = graph
            app.state.executor = executor
            app.state.checkpoint_db_path = str(ckpt_path)
            logger.info(
                "API ready | model=%s | checkpoints=%s | audit=%s",
                settings.llm_model,
                ckpt_path,
                ledger_path,
            )
            try:
                yield
            finally:
                if owns_llm and hasattr(llm_client, "close"):
                    await llm_client.close()

    app = FastAPI(
        title="data-incident-copilot",
        description="Multi-Agent Data Pipeline Incident Triage & Remediation Copilot (LangGraph 1.3 + SQLite HITL).",
        version="0.1.0",
        lifespan=lifespan,
    )

    @app.get("/", include_in_schema=False)
    async def serve_ui() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/health")
    async def health() -> dict[str, Any]:
        executor: IdempotentActionExecutor = app.state.executor
        return {
            "status": "ok",
            "model": settings.llm_model,
            "strict_msgpack": settings.langgraph_strict_msgpack,
            "incidents_loaded": len(list_incidents()),
            "executed_receipts": len(executor.list_receipts()),
            "checkpoint_db": app.state.checkpoint_db_path,
        }

    @app.get("/incidents", response_model=list[IncidentAlert])
    async def get_incidents() -> list[IncidentAlert]:
        return list_incidents()

    @app.get("/receipts", response_model=list[ExecutionReceipt])
    async def get_receipts() -> list[ExecutionReceipt]:
        executor: IdempotentActionExecutor = app.state.executor
        return executor.list_receipts()

    @app.get("/threads/{thread_id}", response_model=ThreadStatusResponse)
    async def get_thread(thread_id: str) -> ThreadStatusResponse:
        graph = app.state.graph
        cfg = {"configurable": {"thread_id": thread_id}}
        snap = await graph.aget_state(cfg)
        if not snap or not snap.values:
            raise HTTPException(status_code=404, detail=f"Thread '{thread_id}' not found.")
        return snapshot_to_thread_status(thread_id, snap)

    @app.post("/triage", response_model=ThreadStatusResponse)
    async def start_triage(payload: TriageStartRequest) -> ThreadStatusResponse:
        try:
            inc = get_incident(payload.incident_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        thread_id = payload.thread_id or f"{inc.incident_id.lower()}-{uuid.uuid4().hex[:8]}"
        graph = app.state.graph
        cfg = {"configurable": {"thread_id": thread_id}}

        try:
            await graph.ainvoke({"incident_id": inc.incident_id}, config=cfg)
            snap = await graph.aget_state(cfg)
            return snapshot_to_thread_status(thread_id, snap)
        except BaseException as exc:
            root = _unwrap_exception(exc)
            if isinstance(root, APIStatusError):
                detail = f"LLM HTTP {root.status_code}: {root.body or root.message}"
                logger.error(detail)
                raise HTTPException(status_code=502, detail=detail) from root
            if isinstance(root, Exception):
                logger.exception("Triage failed", exc_info=root)
                raise HTTPException(status_code=500, detail=f"Triage error: {root}") from root
            raise

    @app.post("/triage/stream")
    async def start_triage_stream(payload: TriageStartRequest) -> StreamingResponse:
        try:
            inc = get_incident(payload.incident_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        thread_id = payload.thread_id or f"{inc.incident_id.lower()}-{uuid.uuid4().hex[:8]}"
        graph = app.state.graph
        cfg = {"configurable": {"thread_id": thread_id}}

        async def event_generator() -> AsyncIterator[str]:
            yield _sse_event("started", {"thread_id": thread_id, "incident_id": inc.incident_id})
            try:
                async for chunk in graph.astream(
                    {"incident_id": inc.incident_id},
                    config=cfg,
                    stream_mode="updates",
                ):
                    for node_name, update in chunk.items():
                        if node_name == "__interrupt__":
                            yield _sse_event(
                                "interrupt",
                                {
                                    "thread_id": thread_id,
                                    "payload": _extract_interrupt_value(update),
                                },
                            )
                        else:
                            traces = update.get("node_trace", []) if isinstance(update, dict) else []
                            yield _sse_event(
                                "node",
                                {"thread_id": thread_id, "node": node_name, "traces": traces},
                            )

                snap = await graph.aget_state(cfg)
                status = snapshot_to_thread_status(thread_id, snap)
                yield _sse_event("complete", status.model_dump())
            except BaseException as exc:
                root = _unwrap_exception(exc)
                msg = (
                    f"LLM HTTP {root.status_code}: {root.body or root.message}"
                    if isinstance(root, APIStatusError)
                    else str(root)
                )
                logger.error("SSE triage failed: %s", msg)
                yield _sse_event("error", {"detail": msg})

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/threads/{thread_id}/resume", response_model=ThreadStatusResponse)
    async def resume_thread(thread_id: str, payload: ResumeRequest) -> ThreadStatusResponse:
        graph = app.state.graph
        cfg = {"configurable": {"thread_id": thread_id}}

        snap = await graph.aget_state(cfg)
        if not snap or not snap.values:
            raise HTTPException(status_code=404, detail=f"Thread '{thread_id}' not found.")

        current = snapshot_to_thread_status(thread_id, snap)
        if current.status != "awaiting_approval":
            raise HTTPException(
                status_code=409,
                detail=f"Thread '{thread_id}' is '{current.status}', not awaiting approval.",
            )

        try:
            await graph.ainvoke(Command(resume=payload.model_dump()), config=cfg)
            updated_snap = await graph.aget_state(cfg)
            return snapshot_to_thread_status(thread_id, updated_snap)
        except BaseException as exc:
            root = _unwrap_exception(exc)
            if isinstance(root, APIStatusError):
                detail = f"LLM HTTP {root.status_code}: {root.body or root.message}"
                logger.error(detail)
                raise HTTPException(status_code=502, detail=detail) from root
            if isinstance(root, Exception):
                logger.exception("Resume failed", exc_info=root)
                raise HTTPException(status_code=500, detail=f"Resume error: {root}") from root
            raise

    @app.post("/threads/{thread_id}/resume/stream")
    async def resume_thread_stream(thread_id: str, payload: ResumeRequest) -> StreamingResponse:
        graph = app.state.graph
        cfg = {"configurable": {"thread_id": thread_id}}

        snap = await graph.aget_state(cfg)
        if not snap or not snap.values:
            raise HTTPException(status_code=404, detail=f"Thread '{thread_id}' not found.")

        current = snapshot_to_thread_status(thread_id, snap)
        if current.status != "awaiting_approval":
            raise HTTPException(
                status_code=409,
                detail=f"Thread '{thread_id}' is '{current.status}', not awaiting approval.",
            )

        async def event_generator() -> AsyncIterator[str]:
            yield _sse_event(
                "resuming",
                {"thread_id": thread_id, "decision": payload.decision, "reviewer": payload.reviewer},
            )
            try:
                async for chunk in graph.astream(
                    Command(resume=payload.model_dump()),
                    config=cfg,
                    stream_mode="updates",
                ):
                    for node_name, update in chunk.items():
                        if node_name == "__interrupt__":
                            yield _sse_event(
                                "interrupt",
                                {
                                    "thread_id": thread_id,
                                    "payload": _extract_interrupt_value(update),
                                },
                            )
                        else:
                            traces = update.get("node_trace", []) if isinstance(update, dict) else []
                            yield _sse_event(
                                "node",
                                {"thread_id": thread_id, "node": node_name, "traces": traces},
                            )

                updated_snap = await graph.aget_state(cfg)
                status = snapshot_to_thread_status(thread_id, updated_snap)
                yield _sse_event("complete", status.model_dump())
            except BaseException as exc:
                root = _unwrap_exception(exc)
                msg = (
                    f"LLM HTTP {root.status_code}: {root.body or root.message}"
                    if isinstance(root, APIStatusError)
                    else str(root)
                )
                logger.error("SSE resume failed: %s", msg)
                yield _sse_event("error", {"detail": msg})

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.get("/benchmarks")
    async def benchmarks() -> dict[str, Any]:
        eval_file = EVALS_DIR / "trajectory_eval_results.json"
        if not eval_file.exists():
            return {"available": False, "results": None}
        return {"available": True, "results": json.loads(eval_file.read_text(encoding="utf-8"))}

    return app


app = create_app()