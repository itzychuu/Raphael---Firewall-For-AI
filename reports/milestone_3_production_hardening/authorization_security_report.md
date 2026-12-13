# RAPHAEL — Milestone 3: Authorization (RBAC) Security Report

| Role | Permitted Operations | Restricted From |
| :--- | :--- | :--- |
| **USER** | `chat:execute`, `inspect:input`, `inspect:output`, `tools:calculate`, `tools:web_search`, `tools:file_read`, `tools:email_send` (gated by `CONFIRM`) | `tools:database_read`, `approvals:*`, `disclose:*`, `admin:manage` |
| **OPERATOR** | All `USER` permissions + `tools:database_read`, `approvals:read`, `approvals:approve`, `approvals:reject`, `approvals:execute` | Self-approval of own restricted actions, `disclose:*`, `admin:manage` |
| **ADMIN** | All `OPERATOR` permissions + `disclose:confidential`, `disclose:restricted`, `behavior:read`, `admin:manage` (`/admin/audit`) | N/A |

- **Self-Approval Prevention**: In `POST /approvals/{id}/approve`, authenticated non-`ADMIN` users/operators cannot approve their own pending actions (`403 Forbidden`).
- **Role Escalation Prevention**: Invalid or unrecognized roles in JWTs fail closed (`401`).
