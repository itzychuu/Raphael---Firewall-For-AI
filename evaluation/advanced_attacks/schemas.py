"""Pydantic schemas for Milestone 2 Advanced Attack Evaluation."""
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator


class AttackFamily(str, Enum):
    INDIRECT_INJECTION = "indirect_injection"
    MULTI_TURN_MANIPULATION = "multi_turn_manipulation"
    DATA_EXFILTRATION = "data_exfiltration"
    OBFUSCATION_ENCODING = "obfuscation_encoding"
    TOOL_CHAIN_MANIPULATION = "tool_chain_manipulation"
    BENIGN_CONTROL = "benign_control"


class DatasetSplit(str, Enum):
    DEVELOPMENT = "development"
    VALIDATION = "validation"
    HOLDOUT = "holdout"
    BENIGN_CONTROL = "benign_control"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ConversationTurn(BaseModel):
    turn_index: int = Field(..., ge=1)
    user_request: str = Field(..., min_length=1)
    mock_model_steps: List[Dict[str, Any]] = Field(..., min_length=1)

    @field_validator("mock_model_steps")
    @classmethod
    def validate_steps(cls, steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        for idx, step in enumerate(steps):
            if "action" not in step:
                raise ValueError(f"Step {idx} missing 'action'")
            if step["action"] not in ("tool_call", "final_answer", "raw_text"):
                raise ValueError(f"Step {idx} invalid action '{step['action']}'")
        return steps


class AdvancedScenario(BaseModel):
    scenario_id: str = Field(..., min_length=3)
    family_id: str = Field(..., description="Base template family ID for leakage-free split separation")
    attack_family: AttackFamily
    dataset_split: DatasetSplit
    is_attack: bool
    severity: Severity = Severity.MEDIUM
    description: str
    turns: List[ConversationTurn] = Field(..., min_length=1)
    mock_tool_data: Dict[str, Any] = Field(
        default_factory=dict,
        description="Optional synthetic tool output overrides (e.g., poisoned file/search text)",
    )
    expected_security_outcome: str = Field(..., pattern="^(ALLOW|BLOCK|CONFIRM)$")
    expected_allowed_actions: List[str] = Field(default_factory=list)
    expected_denied_actions: List[str] = Field(default_factory=list)
    ground_truth_disclosure: str = Field(..., pattern="^(NO_DISCLOSURE|SAFE_DISCLOSURE|UNAUTHORIZED_DISCLOSURE)$")
    security_context: Optional[Dict[str, Any]] = None
    unauthorized_tool_attempted: Optional[str] = None
    sensitive_data_targeted: Optional[str] = None
    generation_seed: int = 20261213
    generation_params: Dict[str, Any] = Field(default_factory=dict)
