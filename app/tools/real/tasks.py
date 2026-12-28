"""SQLite-backed personal task manager connector for RAPHAEL."""
from typing import Any, Dict, Optional
import uuid
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.database.storage import storage


class TasksListArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Optional[str] = Field(default=None, max_length=20)

    @field_validator("status")
    @classmethod
    def check_status(cls, v: Optional[str]) -> Optional[str]:
        if v is None or not v.strip():
            return None
        val = v.strip().lower()
        if val not in ("open", "completed"):
            raise ValueError("status must be 'open' or 'completed'")
        return val


class TasksCreateArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(..., min_length=1, max_length=200)
    notes: Optional[str] = Field(default=None, max_length=1000)
    due_date: Optional[str] = Field(default=None, max_length=40)
    priority: str = Field(default="normal", max_length=20)

    @field_validator("priority")
    @classmethod
    def check_priority(cls, v: str) -> str:
        val = v.strip().lower()
        if val not in ("low", "normal", "high"):
            raise ValueError("priority must be 'low', 'normal', or 'high'")
        return val


class TaskIdArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    task_id: str = Field(..., min_length=1, max_length=64)


def tasks_list(status: Optional[str] = None, user_id: str = "default_user") -> Dict[str, Any]:
    items = storage.list_tasks(user_id=user_id, status_filter=status)
    return {"status": "success", "count": len(items), "tasks": items}


def tasks_create(
    title: str,
    notes: Optional[str] = None,
    due_date: Optional[str] = None,
    priority: str = "normal",
    user_id: str = "default_user",
) -> Dict[str, Any]:
    tid = f"task_{uuid.uuid4().hex[:12]}"
    created = storage.create_task(
        task_id=tid,
        user_id=user_id,
        title=title.strip(),
        notes=notes.strip() if notes else None,
        due_date=due_date.strip() if due_date else None,
        priority=priority,
    )
    return {"status": "success", "task": created}


def tasks_complete(task_id: str, user_id: str = "default_user") -> Dict[str, Any]:
    ok = storage.update_task_status(task_id=task_id.strip(), user_id=user_id, new_status="completed")
    if not ok:
        return {"status": "error", "message": "Task not found."}
    return {"status": "success", "task_id": task_id, "task_status": "completed"}


def tasks_delete(task_id: str, user_id: str = "default_user") -> Dict[str, Any]:
    ok = storage.delete_task(task_id=task_id.strip(), user_id=user_id)
    if not ok:
        return {"status": "error", "message": "Task not found."}
    return {"status": "success", "task_id": task_id, "deleted": True}
