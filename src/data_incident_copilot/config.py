import os
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    llm_api_key: str
    llm_base_url: str | None = None
    llm_model: str = "gemini-3.5-flash-lite"
    llm_timeout_seconds: float = 25.0

    checkpoint_db_path: Path = Path("data/checkpoints.sqlite")
    audit_db_path: Path = Path("data/audit_ledger.sqlite")
    langgraph_strict_msgpack: bool = True
    max_replan_attempts: int = 2


settings = Settings()

# Enforce strict msgpack deserialization for LangGraph checkpointers
if settings.langgraph_strict_msgpack:
    os.environ.setdefault("LANGGRAPH_STRICT_MSGPACK", "true")