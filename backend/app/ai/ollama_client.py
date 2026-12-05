"""Optional Ollama local LLM client with graceful offline fallback."""

from typing import Any, Dict, List, Optional
import httpx

from app.core.config import settings


class OllamaClient:
    """Communicates with a local Ollama server if available and enabled."""

    def __init__(self, base_url: Optional[str] = None, model: Optional[str] = None):
        self.base_url = (base_url or settings.OLLAMA_BASE_URL).rstrip("/")
        self.model = model or settings.OLLAMA_MODEL

    def get_status(self) -> Dict[str, Any]:
        """Check if local Ollama server is reachable and list available models."""
        if not settings.OLLAMA_ENABLED:
            return {
                "enabled": False,
                "available": False,
                "base_url": self.base_url,
                "configured_model": self.model,
                "models": [],
                "message": "Ollama integration disabled in configuration; using built-in demo agent and deterministic rules.",
            }

        try:
            with httpx.Client(timeout=2.0) as client:
                resp = client.get(f"{self.base_url}/api/tags")
                resp.raise_for_status()
                data = resp.json()
                models: List[str] = [m.get("name", "") for m in data.get("models", []) if m.get("name")]
                return {
                    "enabled": True,
                    "available": True,
                    "base_url": self.base_url,
                    "configured_model": self.model,
                    "models": models,
                    "message": f"Connected to local Ollama ({len(models)} model(s) installed).",
                }
        except Exception as exc:
            return {
                "enabled": True,
                "available": False,
                "base_url": self.base_url,
                "configured_model": self.model,
                "models": [],
                "message": (
                    f"Ollama not reachable at {self.base_url} ({type(exc).__name__}). "
                    "SentinelAI operates normally using the local demo agent and hybrid rule/ML engine."
                ),
            }

    def analyze_security_context(self, action_summary: str) -> Optional[str]:
        """Optionally request a local LLM security explanation when Ollama is running."""
        status = self.get_status()
        if not status["available"]:
            return None

        target_model = self.model if self.model in status["models"] else (status["models"][0] if status["models"] else self.model)
        prompt = (
            "You are a concise cybersecurity analyst for SentinelAI. "
            "In 2 sentences, explain the security risk of this AI coding agent action:\n"
            f"{action_summary}"
        )
        try:
            with httpx.Client(timeout=10.0) as client:
                resp = client.post(
                    f"{self.base_url}/api/generate",
                    json={"model": target_model, "prompt": prompt, "stream": False},
                )
                resp.raise_for_status()
                return (resp.json().get("response") or "").strip() or None
        except Exception:
            return None

    def propose_agent_actions(self, task_prompt: str) -> Optional[str]:
        """Optionally ask local Ollama model to propose structured coding steps for a task."""
        status = self.get_status()
        if not status["available"]:
            return None
        target_model = self.model if self.model in status["models"] else (status["models"][0] if status["models"] else self.model)
        try:
            with httpx.Client(timeout=15.0) as client:
                resp = client.post(
                    f"{self.base_url}/api/generate",
                    json={
                        "model": target_model,
                        "prompt": (
                            "List concise numbered file and command steps for this coding task. "
                            "Do not include dangerous commands.\nTask: " + task_prompt
                        ),
                        "stream": False,
                    },
                )
                resp.raise_for_status()
                return (resp.json().get("response") or "").strip() or None
        except Exception:
            return None


ollama_client = OllamaClient()
