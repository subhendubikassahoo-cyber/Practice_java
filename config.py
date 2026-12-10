"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent


class Settings(BaseSettings):
    """Centralized configuration for API, agents, governance, and database."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = Field(default="Governed Multi-Agent Cybersecurity System")
    demo_mode: bool = Field(default=True)
    openai_api_key: str = Field(default="")
    openai_model: str = Field(default="gpt-4o-mini")

    database_path: str = Field(default=str(BASE_DIR / "governed_cybersecurity.db"))
    api_host: str = Field(default="127.0.0.1")
    api_port: int = Field(default=8000)
    api_base_url: str = Field(default="http://127.0.0.1:8000")
    api_auth_key: str = Field(default="")

    default_max_tool_calls: int = Field(default=10)
    default_max_retries: int = Field(default=2)
    default_max_execution_seconds: float = Field(default=30.0)
    default_api_call_budget: int = Field(default=8)
    work_order_signing_secret: str = Field(
        default="simulated-local-work-order-hmac-secret-change-in-prod"
    )

    @property
    def llm_enabled(self) -> bool:
        """Return True only when DEMO_MODE is false and an OpenAI API key is set."""
        return (not self.demo_mode) and bool(self.openai_api_key.strip())

    def resolved_db_path(self) -> str:
        """Resolve database path relative to project directory if relative."""
        p = Path(self.database_path)
        if not p.is_absolute():
            p = BASE_DIR / p
        return str(p)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
