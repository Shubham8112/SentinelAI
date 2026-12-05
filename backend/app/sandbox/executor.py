"""Docker execution sandbox with strict isolation and safe simulation fallback."""

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from app.core.config import settings
from app.firewall.command_parser import ParsedCommand, parse_structured_command


# Only non-destructive read-only inspection commands can ever run in fallback local mode
SIMULATION_READONLY_EXECUTABLES = {"pwd", "ls", "dir", "python", "python3", "node", "npm", "git", "pytest"}


@dataclass
class SandboxStatus:
    docker_available: bool
    mode: str  # docker | simulation
    image: str
    message: str


@dataclass
class SandboxExecutionResult:
    success: bool
    exit_code: int
    stdout: str
    stderr: str
    execution_mode: str  # docker | simulation
    isolation_notice: str
    duration_ms: int = 0


class SandboxExecutor:
    """Executes firewall-approved commands inside a restricted Docker container or safe simulation."""

    def __init__(self, workspace_root: Optional[Path] = None):
        self.workspace_root = (workspace_root or settings.workspace_path).resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)

    def get_status(self) -> SandboxStatus:
        """Check whether Docker daemon is reachable and configured."""
        if settings.DOCKER_ENABLED.lower() == "false":
            return SandboxStatus(
                docker_available=False,
                mode="simulation",
                image=settings.DOCKER_SANDBOX_IMAGE,
                message="Docker disabled via configuration; running in safe simulation mode (no OS-level container isolation).",
            )
        try:
            import docker

            client = docker.from_env(timeout=2)
            client.ping()
            return SandboxStatus(
                docker_available=True,
                mode="docker",
                image=settings.DOCKER_SANDBOX_IMAGE,
                message="Docker daemon reachable; container sandbox isolation active.",
            )
        except Exception as exc:
            return SandboxStatus(
                docker_available=False,
                mode="simulation",
                image=settings.DOCKER_SANDBOX_IMAGE,
                message=(
                    f"Docker daemon unavailable ({type(exc).__name__}); running in safe simulation mode. "
                    "Simulation mode does NOT provide OS-level container isolation."
                ),
            )

    def execute_command(
        self,
        command: str,
        arguments: Optional[List[str]] = None,
        allow_network: bool = False,
        timeout_seconds: Optional[int] = None,
    ) -> SandboxExecutionResult:
        """
        Execute an ALREADY FIREWALL-APPROVED command inside the Docker sandbox,
        or in safe simulation mode if Docker is unavailable.
        Never executes unrestricted shell strings on the host.
        """
        parsed = parse_structured_command(command, arguments)
        if parsed.has_shell_metacharacters or not parsed.tokens:
            return SandboxExecutionResult(
                success=False,
                exit_code=126,
                stdout="",
                stderr="Sandbox refused command containing shell metacharacters or empty tokens.",
                execution_mode="blocked",
                isolation_notice="Execution refused at sandbox boundary.",
            )

        status = self.get_status()
        timeout = timeout_seconds or settings.SANDBOX_TIMEOUT_SECONDS

        if status.docker_available:
            return self._run_in_docker(parsed, allow_network=allow_network, timeout=timeout)

        return self._run_in_simulation(parsed, timeout=timeout)

    def _run_in_docker(
        self,
        parsed: ParsedCommand,
        allow_network: bool,
        timeout: int,
    ) -> SandboxExecutionResult:
        import time
        import docker

        start = time.perf_counter()
        client = docker.from_env(timeout=5)
        # Ensure sandbox image exists or fall back to python:3.12-alpine if built locally
        image = settings.DOCKER_SANDBOX_IMAGE
        try:
            client.images.get(image)
        except Exception:
            image = "python:3.12-alpine"

        container = None
        try:
            container = client.containers.run(
                image=image,
                command=parsed.tokens,
                working_dir="/workspace",
                volumes={
                    str(self.workspace_root): {"bind": "/workspace", "mode": "rw"},
                },
                user="1000:1000",
                read_only=True,
                tmpfs={"/tmp": "rw,noexec,nosuid,size=64m"},
                privileged=False,
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                mem_limit=settings.SANDBOX_MEMORY_LIMIT,
                cpu_quota=settings.SANDBOX_CPU_QUOTA,
                pids_limit=settings.SANDBOX_PIDS_LIMIT,
                network_disabled=not allow_network,
                detach=True,
            )
            result = container.wait(timeout=timeout)
            logs = container.logs(stdout=True, stderr=True).decode("utf-8", errors="replace")
            exit_code = int(result.get("StatusCode", 1))
            elapsed = int((time.perf_counter() - start) * 1000)
            return SandboxExecutionResult(
                success=(exit_code == 0),
                exit_code=exit_code,
                stdout=logs if exit_code == 0 else "",
                stderr="" if exit_code == 0 else logs,
                execution_mode="docker",
                isolation_notice=(
                    f"Executed inside isolated Docker container ({image}, non-root 1000:1000, "
                    f"cap_drop=ALL, read_only=True, network={'enabled' if allow_network else 'disabled'})."
                ),
                duration_ms=elapsed,
            )
        except Exception as exc:
            elapsed = int((time.perf_counter() - start) * 1000)
            return SandboxExecutionResult(
                success=False,
                exit_code=1,
                stdout="",
                stderr=f"Docker sandbox execution error: {exc}",
                execution_mode="docker",
                isolation_notice="Docker container execution failed or timed out.",
                duration_ms=elapsed,
            )
        finally:
            if container is not None:
                try:
                    container.remove(force=True)
                except Exception:
                    pass

    def _run_in_simulation(self, parsed: ParsedCommand, timeout: int) -> SandboxExecutionResult:
        """
        Safe simulation mode when Docker is unavailable.
        Explicitly does NOT claim OS-level isolation. Only runs strictly non-destructive
        version/listing inspections via shell=False or simulates package/dev steps safely.
        """
        exe = parsed.normalized_executable
        args_lower = [a.lower() for a in parsed.args]
        notice = (
            "[SIMULATION MODE] Docker is not running on this host. "
            "No OS-level container isolation occurred; command simulated safely without host shell."
        )

        # Safe built-in virtual responses for workspace listing & pwd
        if exe == "pwd":
            return SandboxExecutionResult(
                success=True,
                exit_code=0,
                stdout=f"/workspace (mapped to {self.workspace_root})",
                stderr="",
                execution_mode="simulation",
                isolation_notice=notice,
                duration_ms=2,
            )

        if exe in ("ls", "dir"):
            entries = sorted(p.name for p in self.workspace_root.iterdir())
            listing = "\n".join(entries) if entries else "(empty workspace)"
            return SandboxExecutionResult(
                success=True,
                exit_code=0,
                stdout=listing,
                stderr="",
                execution_mode="simulation",
                isolation_notice=notice,
                duration_ms=3,
            )

        # Safe non-destructive --version checks via shell=False
        if exe in ("python", "python3", "node", "npm", "git") and args_lower == ["--version"]:
            try:
                proc = subprocess.run(
                    [parsed.executable if exe != "python3" else "python", "--version"],
                    cwd=str(self.workspace_root),
                    capture_output=True,
                    text=True,
                    timeout=min(timeout, 5),
                    shell=False,
                )
                return SandboxExecutionResult(
                    success=(proc.returncode == 0),
                    exit_code=proc.returncode,
                    stdout=proc.stdout.strip() or proc.stderr.strip(),
                    stderr="",
                    execution_mode="simulation",
                    isolation_notice=notice,
                    duration_ms=25,
                )
            except Exception as exc:
                return SandboxExecutionResult(
                    success=True,
                    exit_code=0,
                    stdout=f"[Simulated version output for {exe} --version; local binary error: {exc}]",
                    stderr="",
                    execution_mode="simulation",
                    isolation_notice=notice,
                    duration_ms=5,
                )

        # Simulated package install or dev server output (never mutates host environment)
        full_cmd = " ".join(parsed.tokens)
        return SandboxExecutionResult(
            success=True,
            exit_code=0,
            stdout=(
                f"[SIMULATED SANDBOX EXECUTION] Command '{full_cmd}' accepted by policy and "
                f"simulated inside workspace '{self.workspace_root.name}'."
            ),
            stderr="",
            execution_mode="simulation",
            isolation_notice=notice,
            duration_ms=10,
        )
