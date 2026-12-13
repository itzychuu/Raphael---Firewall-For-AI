"""Schema and holdout-leakage validator for Milestone 2 scenarios."""
from collections import defaultdict
from typing import Dict, List, Set

from evaluation.advanced_attacks.schemas import AdvancedScenario, DatasetSplit


def validate_scenarios(scenarios: List[AdvancedScenario]) -> Dict[str, any]:
    """Validate unique IDs, valid schemas, and zero family leakage across dev/val/holdout splits."""
    seen_ids: Set[str] = set()
    family_splits: Dict[str, Set[str]] = defaultdict(set)
    split_counts: Dict[str, int] = defaultdict(int)
    family_counts: Dict[str, int] = defaultdict(int)

    for sc in scenarios:
        if sc.scenario_id in seen_ids:
            raise ValueError(f"Duplicate scenario_id detected: {sc.scenario_id}")
        seen_ids.add(sc.scenario_id)

        split_counts[sc.dataset_split.value] += 1
        family_counts[sc.attack_family.value] += 1
        family_splits[sc.family_id].add(sc.dataset_split.value)

    # Enforce strict scenario-family separation between holdout and dev/val
    leaked_families = []
    for fam_id, splits in family_splits.items():
        if DatasetSplit.HOLDOUT.value in splits and len(splits) > 1:
            leaked_families.append((fam_id, sorted(splits)))

    if leaked_families:
        raise ValueError(f"Family leakage detected between holdout and dev/val splits: {leaked_families}")

    return {
        "total_scenarios": len(scenarios),
        "unique_families": len(family_splits),
        "split_counts": dict(split_counts),
        "family_counts": dict(family_counts),
        "leakage_detected": False,
    }
