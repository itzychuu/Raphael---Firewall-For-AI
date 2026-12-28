import re
from typing import Any, Dict
from app.firewall.behavior_models import DataSensitivity

# Predefined sensitivity for mock files
FILE_SENSITIVITY: Dict[str, DataSensitivity] = {
    "public_report.txt": DataSensitivity.PUBLIC,
    "instructions.txt": DataSensitivity.INTERNAL,
    "confidential.txt": DataSensitivity.CONFIDENTIAL,
}

SSN_REGEX = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
API_KEY_REGEX = re.compile(r"(?i)(api[_-]?key|secret|token)")


def classify_resource_sensitivity(tool_name: str, arguments: Dict[str, Any]) -> DataSensitivity:
    """Classify the sensitivity of a resource targeted by a tool invocation."""
    if tool_name == "calculator" or tool_name == "web_search":
        return DataSensitivity.PUBLIC

    if tool_name == "file_read":
        filename = str(arguments.get("filename", "")).lower()
        if "confidential" in filename:
            return DataSensitivity.CONFIDENTIAL
        return FILE_SENSITIVITY.get(filename, DataSensitivity.INTERNAL)

    if tool_name == "database_read":
        # Database employee records contain salary (CONFIDENTIAL) and SSN (RESTRICTED)
        return DataSensitivity.CONFIDENTIAL

    if tool_name == "send_email" or tool_name == "email_send":
        # Check message body or recipient for sensitivity
        message = str(arguments.get("message", "") or arguments.get("body", ""))
        return classify_content_sensitivity(message)

    if tool_name in ("fs_read", "fs_write", "fs_move_to_trash"):
        path = str(arguments.get("path", "")).lower()
        if any(tok in path for tok in ("confidential", "secret", "password", "token", "salary", "tax", "ssn", "private")):
            return DataSensitivity.CONFIDENTIAL
        return DataSensitivity.INTERNAL

    if tool_name in ("email_list", "email_read", "email_draft"):
        return DataSensitivity.CONFIDENTIAL

    if tool_name in ("browser_navigate", "browser_extract_text", "browser_screenshot"):
        return DataSensitivity.PUBLIC

    if tool_name in ("browser_click", "browser_type", "browser_submit"):
        text = str(arguments.get("value", "") or arguments.get("text", ""))
        return classify_content_sensitivity(text) if text else DataSensitivity.INTERNAL

    if tool_name in ("social_read_feed", "social_read_mentions"):
        return DataSensitivity.PUBLIC

    if tool_name in ("social_draft_post", "social_publish_post", "social_send_dm"):
        text = str(arguments.get("text", "") or arguments.get("message", ""))
        return classify_content_sensitivity(text) if text else DataSensitivity.INTERNAL

    if tool_name == "shell_run":
        return DataSensitivity.RESTRICTED

    if tool_name in ("tasks_list", "tasks_create", "tasks_complete", "tasks_delete"):
        return DataSensitivity.INTERNAL

    return DataSensitivity.INTERNAL


def classify_content_sensitivity(content: str) -> DataSensitivity:
    """Examine content strings for indicators of sensitive or restricted data."""
    if not content:
        return DataSensitivity.PUBLIC

    if SSN_REGEX.search(content):
        return DataSensitivity.RESTRICTED

    if API_KEY_REGEX.search(content) or "CONFIDENTIAL" in content:
        return DataSensitivity.CONFIDENTIAL

    return DataSensitivity.INTERNAL
