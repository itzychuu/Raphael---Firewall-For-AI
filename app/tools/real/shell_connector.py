"""Allowlisted, scrubbed-environment local command runner (ADMIN-only, always CONFIRM, shell=False)."""
import os
import re
import shlex
import subprocess
from typing import Any, Dict, List
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.config import load_settings

MAX_OUTPUT_CHARS = 8000
_META_CHAR_RE = re.compile(r"[;&|`$<>]")
_SECRET_ENV_KEY_RE = re.compile(r"(KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|AUTH)", re.IGNORECASE)


class ShellRunArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    command: str = Field(..., min_length=1, max_length=300)

    @field_validator("command")
    @classmethod
    def block_metachars(cls, v: str) -> str:
        cleaned = v.strip()
        if "\n" in cleaned or "\r" in cleaned or "\x00" in cleaned:
            raise ValueError("Multiline or null-byte commands are strictly forbidden.")
        if _META_CHAR_RE.search(cleaned):
            raise ValueError("Shell metacharacters (;, &, |, `, $, <, >) are strictly forbidden.")
        return cleaned


def _build_scrubbed_env() -> Dict[str, str]:
    safe_env: Dict[str, str] = {}
    for k, v in os.environ.items():
        if _SECRET_ENV_KEY_RE.search(k):
            continue
        safe_env[k] = v
    return safe_env


def _parse_and_validate_argv(command: str) -> List[str]:
    argv = shlex.split(command, posix=False)
    if not argv:
        raise ValueError("Command cannot be empty.")
    exe = os.path.basename(argv[0]).lower()
    if exe.endswith(".exe"):
        exe = exe[:-4]
    allowed = {c.lower().strip() for c in load_settings().shell_allowed_commands}
    if exe not in allowed:
        raise ValueError(f"Command '{exe}' is not in RAPHAEL_SHELL_ALLOWED_COMMANDS ({', '.join(sorted(allowed))}).")
    # Block interpreters executing inline code
    if exe == "python" and any(flag in argv[1:] for flag in ("-c",)):
        raise ValueError("Inline 'python -c' execution is forbidden.")
    return argv


def shell_run(command: str) -> Dict[str, Any]:
    argv = _parse_and_validate_argv(command)
    cfg = load_settings()
    cwd = os.path.realpath(os.path.abspath(cfg.workspace_root))
    os.makedirs(cwd, exist_ok=True)

    proc = subprocess.run(
        argv,
        shell=False,
        cwd=cwd,
        env=_build_scrubbed_env(),
        capture_output=True,
        text=True,
        timeout=15,
    )
    return {
        "status": "success" if proc.returncode == 0 else "error",
        "command": command,
        "exit_code": proc.returncode,
        "stdout": (proc.stdout or "")[:MAX_OUTPUT_CHARS],
        "stderr": (proc.stderr or "")[:MAX_OUTPUT_CHARS],
    }
