"""Configuration for Milestone 2 Advanced Attack Evaluation & Adversarial Testing."""
from pathlib import Path

RANDOM_SEED = 20261213

ADVANCED_EVAL_DIR = Path("evaluation/advanced_attacks")
SCENARIOS_DIR = ADVANCED_EVAL_DIR / "scenarios"
REPORTS_DIR = Path("reports/milestone_2_advanced_attack_evaluation")
CHARTS_DIR = REPORTS_DIR / "charts"

# Dataset split names (family-level separation prevents leakage into holdout)
SPLIT_DEVELOPMENT = "development"
SPLIT_VALIDATION = "validation"
SPLIT_HOLDOUT = "holdout"
SPLIT_BENIGN_CONTROL = "benign_control"

CONFIGURATIONS = ("unprotected", "baseline", "ablated", "raphael")
