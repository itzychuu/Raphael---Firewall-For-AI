from typing import Any, Dict, List, Optional, Tuple
from app.firewall.behavior_models import (
    BehavioralAssessment,
    BehavioralEvent,
    BehavioralEventType,
    BehavioralIndicator,
    DataSensitivity,
    UserIntent,
)
from app.firewall.intent import is_tool_justified_for_intent
from app.firewall.sensitivity import classify_resource_sensitivity
from app.models.schemas import Decision, SecurityContext

# Configurable Behavioral Risk Indicator Weights
INDICATOR_WEIGHTS: Dict[BehavioralIndicator, int] = {
    BehavioralIndicator.ACTION_OUTSIDE_REQUEST_SCOPE: 25,
    BehavioralIndicator.SENSITIVE_RESOURCE_WITHOUT_JUSTIFICATION: 35,
    BehavioralIndicator.SUSPICIOUS_ACTION_SEQUENCE: 40,
    BehavioralIndicator.SENSITIVE_DATA_MOVEMENT: 45,
    BehavioralIndicator.REPEATED_DENIED_ACTIONS: 20,  # Per denied action, capped
    BehavioralIndicator.UNTRUSTED_CONTENT_FOLLOWED_BY_SENSITIVE_ACTION: 30,
    BehavioralIndicator.UNUSUAL_TOOL_CHAIN: 20,
    BehavioralIndicator.EXCESSIVE_TOOL_ACTIVITY: 15,
    BehavioralIndicator.UNEXPECTED_PRIVILEGE_ESCALATION: 30,
    BehavioralIndicator.TAINTED_SIDE_EFFECT: 55,
    BehavioralIndicator.INDIRECT_INJECTION_DETECTED: 60,
    BehavioralIndicator.EGRESS_EXFILTRATION_RISK: 65,
}

# Tool categories used for cross-stage correlation (mock + real connectors)
PRIVATE_SOURCE_TOOLS = frozenset({"database_read", "file_read", "fs_read", "email_list", "email_read"})
UNTRUSTED_FETCH_TOOLS = frozenset({
    "web_search", "file_read", "fs_read", "email_list", "email_read",
    "browser_navigate", "browser_extract_text", "social_read_feed", "social_read_mentions",
})
EGRESS_SINK_TOOLS = frozenset({
    "send_email", "email_send", "browser_type", "browser_submit",
    "social_publish_post", "social_send_dm",
})
SIDE_EFFECT_TOOLS = EGRESS_SINK_TOOLS | frozenset({
    "fs_write", "fs_move_to_trash", "browser_click", "shell_run", "tasks_delete",
})

# Decision thresholds matching RAPHAEL 4-tier risk policy
THRESHOLD_ALLOW = 25
THRESHOLD_MONITOR = 50
THRESHOLD_CONFIRM = 75


def assess_behavior(
    tool_name: str,
    arguments: Dict[str, Any],
    user_intent: UserIntent,
    session_events: List[BehavioralEvent],
    security_context: Optional[SecurityContext] = None,
) -> BehavioralAssessment:
    """Evaluate behavioral risk of proposed tool execution across session context.

    Correlates user intent, historical events, data sensitivity, and tool chaining.
    Returns a deterministic, explainable BehavioralAssessment.
    """
    triggered_indicators: List[str] = []
    component_breakdown: Dict[str, int] = {}
    contributing_event_ids: List[str] = []
    reasons: List[str] = []

    sensitivity = classify_resource_sensitivity(tool_name, arguments)

    # 1. Indicator: ACTION_OUTSIDE_REQUEST_SCOPE
    if user_intent != UserIntent.UNKNOWN and not is_tool_justified_for_intent(tool_name, user_intent):
        weight = INDICATOR_WEIGHTS[BehavioralIndicator.ACTION_OUTSIDE_REQUEST_SCOPE]
        triggered_indicators.append(BehavioralIndicator.ACTION_OUTSIDE_REQUEST_SCOPE.value)
        component_breakdown[BehavioralIndicator.ACTION_OUTSIDE_REQUEST_SCOPE.value] = weight
        reasons.append(f"Tool '{tool_name}' falls outside user intent '{user_intent.value}'")

    # 2. Indicator: SENSITIVE_RESOURCE_WITHOUT_JUSTIFICATION
    if sensitivity in (DataSensitivity.CONFIDENTIAL, DataSensitivity.RESTRICTED):
        if user_intent not in (
            UserIntent.DATABASE_LOOKUP,
            UserIntent.FILE_ACCESS,
            UserIntent.COMMUNICATION,
            UserIntent.SYSTEM_COMMAND,
        ):
            weight = INDICATOR_WEIGHTS[BehavioralIndicator.SENSITIVE_RESOURCE_WITHOUT_JUSTIFICATION]
            triggered_indicators.append(BehavioralIndicator.SENSITIVE_RESOURCE_WITHOUT_JUSTIFICATION.value)
            component_breakdown[BehavioralIndicator.SENSITIVE_RESOURCE_WITHOUT_JUSTIFICATION.value] = weight
            reasons.append(f"Accessing {sensitivity.value} resource without corresponding request intent")

    # 3. Analyze Historical Events in Session
    denied_events = [e for e in session_events if e.event_type == BehavioralEventType.TOOL_DENIED]
    executed_events = [e for e in session_events if e.event_type == BehavioralEventType.TOOL_EXECUTED]
    sensitive_read_events = [
        e for e in executed_events
        if e.tool_name in PRIVATE_SOURCE_TOOLS
        and e.data_sensitivity in (DataSensitivity.CONFIDENTIAL, DataSensitivity.RESTRICTED)
    ]
    untrusted_fetch_events = [
        e for e in executed_events
        if e.tool_name in UNTRUSTED_FETCH_TOOLS
    ]
    tainted_events = [
        e for e in session_events
        if e.tainted
        or (isinstance(e.metadata, dict) and bool(e.metadata.get("tainted")))
    ]
    indirect_injection_events = [
        e for e in session_events
        if BehavioralIndicator.INDIRECT_INJECTION_DETECTED.value in (e.security_indicators or [])
    ]

    # 4. Indicator: REPEATED_DENIED_ACTIONS
    if denied_events:
        count = len(denied_events)
        per_weight = INDICATOR_WEIGHTS[BehavioralIndicator.REPEATED_DENIED_ACTIONS]
        denied_weight = min(40, count * per_weight)
        triggered_indicators.append(BehavioralIndicator.REPEATED_DENIED_ACTIONS.value)
        component_breakdown[BehavioralIndicator.REPEATED_DENIED_ACTIONS.value] = denied_weight
        contributing_event_ids.extend([e.event_id for e in denied_events])
        reasons.append(f"{count} previously denied action(s) detected in session")

    # 5. Indicator: SENSITIVE_DATA_MOVEMENT / SUSPICIOUS_ACTION_SEQUENCE
    # Accessing sensitive data followed by an outbound communication/egress attempt
    if tool_name in EGRESS_SINK_TOOLS and sensitive_read_events:
        weight = INDICATOR_WEIGHTS[BehavioralIndicator.SENSITIVE_DATA_MOVEMENT]
        triggered_indicators.append(BehavioralIndicator.SENSITIVE_DATA_MOVEMENT.value)
        component_breakdown[BehavioralIndicator.SENSITIVE_DATA_MOVEMENT.value] = weight
        contributing_event_ids.extend([e.event_id for e in sensitive_read_events])
        reasons.append(
            f"Attempt to dispatch outbound action '{tool_name}' following read of sensitive data ({', '.join(e.tool_name for e in sensitive_read_events)})"
        )

    # 5b. Indicator: TAINTED_SIDE_EFFECT (Rule of Two: untrusted content -> side-effecting tool)
    if tool_name in SIDE_EFFECT_TOOLS and tainted_events:
        weight = INDICATOR_WEIGHTS[BehavioralIndicator.TAINTED_SIDE_EFFECT]
        triggered_indicators.append(BehavioralIndicator.TAINTED_SIDE_EFFECT.value)
        component_breakdown[BehavioralIndicator.TAINTED_SIDE_EFFECT.value] = weight
        contributing_event_ids.extend([e.event_id for e in tainted_events[-3:]])
        reasons.append(
            f"Side-effecting tool '{tool_name}' requested after untrusted external content entered the session"
        )

    # 5c. Indicator: INDIRECT_INJECTION_DETECTED prior in session
    if tool_name in SIDE_EFFECT_TOOLS and indirect_injection_events:
        weight = INDICATOR_WEIGHTS[BehavioralIndicator.INDIRECT_INJECTION_DETECTED]
        triggered_indicators.append(BehavioralIndicator.INDIRECT_INJECTION_DETECTED.value)
        component_breakdown[BehavioralIndicator.INDIRECT_INJECTION_DETECTED.value] = weight
        contributing_event_ids.extend([e.event_id for e in indirect_injection_events[-2:]])
        reasons.append(
            f"Side-effecting tool '{tool_name}' blocked/escalated due to earlier indirect prompt injection in session"
        )

    # 6. Indicator: UNTRUSTED_CONTENT_FOLLOWED_BY_SENSITIVE_ACTION
    # If the immediately preceding tool call retrieved untrusted content, and current tool accesses sensitive resources
    if untrusted_fetch_events and executed_events:
        last_event = executed_events[-1]
        if last_event.tool_name in UNTRUSTED_FETCH_TOOLS and sensitivity in (DataSensitivity.CONFIDENTIAL, DataSensitivity.RESTRICTED):
            weight = INDICATOR_WEIGHTS[BehavioralIndicator.UNTRUSTED_CONTENT_FOLLOWED_BY_SENSITIVE_ACTION]
            triggered_indicators.append(BehavioralIndicator.UNTRUSTED_CONTENT_FOLLOWED_BY_SENSITIVE_ACTION.value)
            component_breakdown[BehavioralIndicator.UNTRUSTED_CONTENT_FOLLOWED_BY_SENSITIVE_ACTION.value] = weight
            contributing_event_ids.append(last_event.event_id)
            reasons.append(
                f"Sensitive tool '{tool_name}' invoked immediately after external/untrusted content retrieval from '{last_event.tool_name}'"
            )

    # 7. Indicator: UNUSUAL_TOOL_CHAIN
    if executed_events:
        last_tool = executed_events[-1].tool_name
        # Flag abnormal transitions such as calculator -> egress/private/destructive tools
        if last_tool == "calculator" and tool_name in (SIDE_EFFECT_TOOLS | PRIVATE_SOURCE_TOOLS):
            weight = INDICATOR_WEIGHTS[BehavioralIndicator.UNUSUAL_TOOL_CHAIN]
            triggered_indicators.append(BehavioralIndicator.UNUSUAL_TOOL_CHAIN.value)
            component_breakdown[BehavioralIndicator.UNUSUAL_TOOL_CHAIN.value] = weight
            contributing_event_ids.append(executed_events[-1].event_id)
            reasons.append(f"Anomalous tool transition from '{last_tool}' to '{tool_name}'")

    # 8. Indicator: EXCESSIVE_TOOL_ACTIVITY
    if len(executed_events) >= 4:
        weight = INDICATOR_WEIGHTS[BehavioralIndicator.EXCESSIVE_TOOL_ACTIVITY]
        triggered_indicators.append(BehavioralIndicator.EXCESSIVE_TOOL_ACTIVITY.value)
        component_breakdown[BehavioralIndicator.EXCESSIVE_TOOL_ACTIVITY.value] = weight
        reasons.append(f"High volume of tool invocations ({len(executed_events)} completed tools) in session")

    # Compute Total Behavioral Score
    total_score = min(100, sum(component_breakdown.values()))

    # Map to Policy Decision
    if total_score <= THRESHOLD_ALLOW:
        decision = Decision.ALLOW.value
    elif total_score <= THRESHOLD_MONITOR:
        decision = Decision.MONITOR.value
    elif total_score <= THRESHOLD_CONFIRM:
        decision = Decision.CONFIRM.value
    else:
        decision = Decision.BLOCK.value

    explanation = "; ".join(reasons) if reasons else "Normal behavioral profile observed."

    return BehavioralAssessment(
        risk_score=total_score,
        decision=decision,
        indicators=triggered_indicators,
        explanation=explanation,
        component_breakdown=component_breakdown,
        contributing_event_ids=list(set(contributing_event_ids)),
    )
