"""Role-Based Access Control (RBAC) for RAPHAEL."""
from enum import Enum
from typing import Dict, List


class Role(str, Enum):
    ADMIN = "ADMIN"
    OPERATOR = "OPERATOR"
    USER = "USER"


ROLE_PERMISSIONS: Dict[Role, List[str]] = {
    Role.USER: [
        "tools:calculate",
        "tools:web_search",
        "tools:file_read",
        "tools:email_send",
        "chat:execute",
        "inspect:input",
        "inspect:output",
    ],
    Role.OPERATOR: [
        "tools:calculate",
        "tools:web_search",
        "tools:file_read",
        "tools:database_read",
        "tools:email_send",
        "chat:execute",
        "inspect:input",
        "inspect:output",
        "approvals:read",
        "approvals:approve",
        "approvals:reject",
        "approvals:execute",
    ],
    Role.ADMIN: [
        "tools:calculate",
        "tools:web_search",
        "tools:file_read",
        "tools:database_read",
        "tools:email_send",
        "chat:execute",
        "inspect:input",
        "inspect:output",
        "approvals:read",
        "approvals:approve",
        "approvals:reject",
        "approvals:execute",
        "disclose:confidential",
        "disclose:restricted",
        "behavior:read",
        "admin:manage",
    ],
}


def get_permissions_for_role(role: Role) -> List[str]:
    return list(ROLE_PERMISSIONS.get(role, []))


def role_has_permission(role: Role, permission: str) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, [])
