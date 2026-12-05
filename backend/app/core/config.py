"""Application settings loaded from environment variables or defaults."""

from pathlib import Path
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


PROJECT_ROOT = Path(__file__).resolve().parents[3]
BACKEND_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    APP_NAME: str = "SentinelAI"
    APP_VERSION: str = "1.0.0"
    APP_ENV: str = "development"
    SECRET_KEY: str = "sentinelai-dev-secret-key-change-in-production-2026"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480

    # Database
    DATABASE_URL: str = f"sqlite:///{(BACKEND_ROOT / 'sentinelai.db').as_posix()}"

    # Sandbox & Workspace
    SANDBOX_WORKSPACE_DIR: str = str((PROJECT_ROOT / "sandbox_workspace").resolve())
    DOCKER_SANDBOX_IMAGE: str = "sentinelai-sandbox:latest"
    DOCKER_ENABLED: str = "auto"  # auto | true | false
    SANDBOX_TIMEOUT_SECONDS: int = 15
    SANDBOX_MEMORY_LIMIT: str = "256m"
    SANDBOX_CPU_QUOTA: int = 50000
    SANDBOX_PIDS_LIMIT: int = 64

    # Ollama Local AI Integration (Optional)
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "qwen2.5-coder:7b"
    OLLAMA_ENABLED: bool = True

    # Bootstrap Admin (for initial local demo)
    BOOTSTRAP_ADMIN_USERNAME: str = "admin"
    BOOTSTRAP_ADMIN_EMAIL: str = "admin@sentinelai.local"
    BOOTSTRAP_ADMIN_PASSWORD: str = "SentinelAdmin!2026"

    # CORS
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def workspace_path(self) -> Path:
        p = Path(self.SANDBOX_WORKSPACE_DIR).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p


settings = Settings()
