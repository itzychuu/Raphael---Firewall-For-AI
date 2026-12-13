# RAPHAEL — Milestone 3: Database & Persistence Report

- **SQLite WAL & Concurrency**: [`app/database/storage.py`](file:///d:/RAPHAEL/app/database/storage.py) configures `PRAGMA busy_timeout=5000;`, `PRAGMA journal_mode=WAL;`, and `PRAGMA synchronous=NORMAL;` under `threading.Lock()`.
- **Schema Migration Tracking**: Added `schema_version` table initialized to version `1` on startup.
- **Atomic Transitions**: `transition_approval_status` uses `UPDATE approvals SET ... WHERE approval_id = ? AND status = ?` so concurrent execution attempts yield at most one `True` outcome.
- **Single-Worker Limitation**: SQLite WAL and the in-memory `RateLimiter` are single-process (`--workers 1`). Multi-worker horizontal scaling requires PostgreSQL and Redis in a future milestone.
