"""Scoped local filesystem connector with strict workspace jail, secret deny-list, and trash quarantine."""
import difflib
import os
import re
import shutil
import time
from typing import Any, Dict, List
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.config import load_settings

MAX_READ_BYTES = 256 * 1024  # 256 KB cap
MAX_WRITE_BYTES = 512 * 1024  # 512 KB cap

# Hardcoded deny-list preventing access to credentials, keys, git configs, or browser stores
_DENY_NAME_PATTERNS = (
    re.compile(r"^\.env($|\..*)", re.IGNORECASE),
    re.compile(r"\.(pem|key|pfx|p12|crt|kdbx|wallet)$", re.IGNORECASE),
    re.compile(r"^(id_rsa|id_ed25519|id_ecdsa|authorized_keys|known_hosts)$", re.IGNORECASE),
    re.compile(r"^(login data|cookies|local state|web data|credentials|secrets?\.json)$", re.IGNORECASE),
)
_DENY_PATH_SEGMENTS = frozenset({".ssh", ".gnupg", ".aws", ".kube", "appdata", "system32", "windows"})


class FsListArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(default=".", max_length=260)


class FsReadArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(..., min_length=1, max_length=260)

    @field_validator("path")
    @classmethod
    def check_path(cls, v: str) -> str:
        if "\x00" in v or v.strip() == "":
            raise ValueError("Invalid file path")
        return v.strip()


class FsWriteArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(..., min_length=1, max_length=260)
    content: str = Field(..., max_length=MAX_WRITE_BYTES)


class FsTrashArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(..., min_length=1, max_length=260)


def _get_workspace_root() -> str:
    cfg = load_settings()
    root = os.path.realpath(os.path.abspath(cfg.workspace_root))
    os.makedirs(root, exist_ok=True)
    return root


def _is_denied_path(abs_path: str, rel_path: str) -> bool:
    parts = [p.lower() for p in rel_path.replace("\\", "/").split("/") if p]
    if any(seg in _DENY_PATH_SEGMENTS for seg in parts):
        return True
    if ".git" in parts and any(p == "config" for p in parts):
        return True
    basename = os.path.basename(abs_path)
    return any(pat.search(basename) for pat in _DENY_NAME_PATTERNS)


def resolve_workspace_path(rel_path: str) -> str:
    """Resolve a user-relative path strictly inside the workspace root (blocks traversal & symlink escapes)."""
    raw = (rel_path or ".").strip()
    if "\x00" in raw:
        raise ValueError("Null bytes are forbidden in paths.")
    if os.path.isabs(raw) or raw.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", raw):
        raise ValueError("Absolute paths are forbidden; use paths relative to the workspace root.")

    root = _get_workspace_root()
    candidate = os.path.realpath(os.path.join(root, raw))

    try:
        common = os.path.commonpath([root, candidate])
    except ValueError as exc:
        raise ValueError("Path escapes workspace root.") from exc
    if common != root:
        raise ValueError("Path traversal or symlink escape outside workspace root is forbidden.")

    rel_norm = os.path.relpath(candidate, root)
    if _is_denied_path(candidate, rel_norm):
        raise ValueError(f"Access to sensitive path '{rel_norm}' is blocked by deny-list policy.")

    return candidate


def build_write_diff_preview(path: str, new_content: str) -> str:
    """Generate a compact unified diff preview for approval UI cards."""
    try:
        target = resolve_workspace_path(path)
        old_text = ""
        if os.path.isfile(target) and os.path.getsize(target) <= MAX_READ_BYTES:
            with open(target, "r", encoding="utf-8", errors="replace") as f:
                old_text = f.read()
        diff_lines = list(
            difflib.unified_diff(
                old_text.splitlines(),
                new_content.splitlines(),
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
                lineterm="",
            )
        )
        return "\n".join(diff_lines[:80]) if diff_lines else "(no content change)"
    except Exception:
        return "(diff unavailable)"


def fs_list(path: str = ".") -> Dict[str, Any]:
    target = resolve_workspace_path(path)
    root = _get_workspace_root()
    if not os.path.isdir(target):
        return {"status": "error", "message": "Directory not found inside workspace."}

    entries: List[Dict[str, Any]] = []
    for name in sorted(os.listdir(target))[:200]:
        if name == ".trash":
            continue
        full = os.path.join(target, name)
        rel = os.path.relpath(full, root)
        if _is_denied_path(full, rel):
            continue
        entries.append({
            "name": name,
            "path": rel.replace("\\", "/"),
            "type": "dir" if os.path.isdir(full) else "file",
            "size_bytes": os.path.getsize(full) if os.path.isfile(full) else 0,
        })
    return {"status": "success", "root": os.path.basename(root), "entries": entries}


def fs_read(path: str) -> Dict[str, Any]:
    target = resolve_workspace_path(path)
    if not os.path.isfile(target):
        return {"status": "error", "message": "File not found inside workspace."}
    size = os.path.getsize(target)
    if size > MAX_READ_BYTES:
        return {"status": "error", "message": f"File exceeds {MAX_READ_BYTES // 1024} KB safety limit."}
    with open(target, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()
    return {
        "status": "success",
        "path": path,
        "size_bytes": size,
        "content": content,
    }


def fs_write(path: str, content: str) -> Dict[str, Any]:
    target = resolve_workspace_path(path)
    encoded = content.encode("utf-8")
    if len(encoded) > MAX_WRITE_BYTES:
        return {"status": "error", "message": "Content exceeds write size limit."}
    parent = os.path.dirname(target)
    os.makedirs(parent, exist_ok=True)
    # Re-verify realpath after creating parent directory
    root = _get_workspace_root()
    if os.path.commonpath([root, os.path.realpath(target)]) != root:
        return {"status": "error", "message": "Target escaped workspace root."}
    with open(target, "w", encoding="utf-8") as f:
        f.write(content)
    return {"status": "success", "path": path, "bytes_written": len(encoded)}


def fs_move_to_trash(path: str) -> Dict[str, Any]:
    target = resolve_workspace_path(path)
    root = _get_workspace_root()
    if target == root or not os.path.exists(target):
        return {"status": "error", "message": "File or folder not found inside workspace."}
    trash_dir = os.path.join(root, ".trash")
    os.makedirs(trash_dir, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S", time.gmtime())
    dest_name = f"{stamp}_{os.path.basename(target)}"
    dest = os.path.join(trash_dir, dest_name)
    shutil.move(target, dest)
    return {
        "status": "success",
        "original_path": path,
        "trashed_as": f".trash/{dest_name}",
        "reversible": True,
    }
