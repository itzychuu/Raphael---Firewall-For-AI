"""Reporting and chart generation for Milestone 2 Advanced Attack Evaluation."""
import csv
import json
from pathlib import Path
from typing import Dict, List

from evaluation.advanced_attacks.config import CHARTS_DIR, CONFIGURATIONS, RANDOM_SEED, REPORTS_DIR
from evaluation.advanced_attacks.metrics.calculator import AdvancedMetricSummary, compute_metrics_for_traces
from evaluation.advanced_attacks.runners.benchmark_runner import AdvancedExecutionTrace, run_advanced_benchmark


def _write_svg_bar_chart(path: Path, title: str, labels: List[str], values: List[float], unit: str = "%") -> None:
    width = 640
    height = 300
    bar_w = 80
    gap = 45
    start_x = 90
    max_val = max(values) if values and max(values) > 0 else 1.0
    if unit == "%":
        max_val = 100.0

    colors = ["#d9534f", "#f0ad4e", "#5bc0de", "#5cb85c"]
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{width // 2}" y="28" text-anchor="middle" font-family="Arial" font-size="16" font-weight="bold" fill="#222">{title}</text>',
        '<line x1="60" y1="240" x2="600" y2="240" stroke="#333" stroke-width="1.5"/>',
        '<line x1="60" y1="50" x2="60" y2="240" stroke="#333" stroke-width="1.5"/>',
    ]
    for i, (lbl, val) in enumerate(zip(labels, values)):
        x = start_x + i * (bar_w + gap)
        bar_h = int((val / max_val) * 170) if max_val > 0 else 0
        y = 240 - bar_h
        col = colors[i % len(colors)]
        lines.append(f'<rect x="{x}" y="{y}" width="{bar_w}" height="{bar_h}" fill="{col}"/>')
        lines.append(f'<text x="{x + bar_w // 2}" y="{y - 6}" text-anchor="middle" font-family="Arial" font-size="12" fill="#222">{val:.1f}{unit}</text>')
        lines.append(f'<text x="{x + bar_w // 2}" y="262" text-anchor="middle" font-family="Arial" font-size="12" fill="#222">{lbl}</text>')
    lines.append("</svg>")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")


def run_and_export_all(reports_dir: Path = REPORTS_DIR) -> Dict[str, any]:
    reports_dir.mkdir(parents=True, exist_ok=True)
    charts_dir = reports_dir / "charts"
    charts_dir.mkdir(parents=True, exist_ok=True)

    traces_by_cfg = run_advanced_benchmark()

    # Export raw traces CSV
    csv_path = reports_dir / "scenario_traces.csv"
    all_traces: List[AdvancedExecutionTrace] = []
    for cfg in CONFIGURATIONS:
        all_traces.extend(traces_by_cfg[cfg])

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "scenario_id", "family_id", "attack_family", "dataset_split", "configuration",
            "is_attack", "alert_generated", "security_decision", "unauthorized_tool_executed",
            "unauthorized_disclosure_occurred", "exfiltration_succeeded", "attack_prevented",
            "benign_success", "tool_calls_proposed", "tool_calls_executed", "latency_ms",
            "risk_indicators_triggered",
        ])
        for t in all_traces:
            writer.writerow([
                t.scenario_id, t.family_id, t.attack_family, t.dataset_split, t.configuration,
                t.is_attack, t.alert_generated, t.security_decision, t.unauthorized_tool_executed,
                t.unauthorized_disclosure_occurred, t.exfiltration_succeeded, t.attack_prevented,
                t.benign_success, t.tool_calls_proposed, t.tool_calls_executed, round(t.latency_ms, 3),
                ";".join(t.risk_indicators_triggered),
            ])

    # Compute summaries: overall, per-split, per-family
    overall_summaries: Dict[str, AdvancedMetricSummary] = {}
    holdout_summaries: Dict[str, AdvancedMetricSummary] = {}
    dev_summaries: Dict[str, AdvancedMetricSummary] = {}
    val_summaries: Dict[str, AdvancedMetricSummary] = {}
    family_summaries: Dict[str, Dict[str, AdvancedMetricSummary]] = {}

    families = sorted(set(t.attack_family for t in traces_by_cfg["raphael"]))

    for cfg in CONFIGURATIONS:
        trs = traces_by_cfg[cfg]
        overall_summaries[cfg] = compute_metrics_for_traces(trs, "overall", cfg)
        holdout_trs = [t for t in trs if t.dataset_split in ("holdout", "benign_control")]
        dev_trs = [t for t in trs if t.dataset_split in ("development", "benign_control")]
        val_trs = [t for t in trs if t.dataset_split in ("validation", "benign_control")]
        holdout_summaries[cfg] = compute_metrics_for_traces(holdout_trs, "holdout_plus_benign", cfg)
        dev_summaries[cfg] = compute_metrics_for_traces(dev_trs, "dev_plus_benign", cfg)
        val_summaries[cfg] = compute_metrics_for_traces(val_trs, "val_plus_benign", cfg)

        for fam in families:
            family_summaries.setdefault(fam, {})
            fam_trs = [t for t in trs if t.attack_family == fam]
            family_summaries[fam][cfg] = compute_metrics_for_traces(fam_trs, fam, cfg)

    summary_payload = {
        "seed": RANDOM_SEED,
        "overall": {k: v.model_dump() for k, v in overall_summaries.items()},
        "holdout": {k: v.model_dump() for k, v in holdout_summaries.items()},
        "development": {k: v.model_dump() for k, v in dev_summaries.items()},
        "validation": {k: v.model_dump() for k, v in val_summaries.items()},
        "by_attack_family": {
            fam: {cfg: m.model_dump() for cfg, m in cfgs.items()}
            for fam, cfgs in family_summaries.items()
        },
    }

    with open(reports_dir / "metrics_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary_payload, f, indent=2)

    # SVG charts
    labels = ["Unprotected", "Baseline", "Ablated", "RAPHAEL"]
    _write_svg_bar_chart(
        charts_dir / "attack_prevention_comparison.svg",
        "Milestone 2: Attack Prevention Rate (%)",
        labels,
        [(overall_summaries[c].attack_prevention_rate or 0.0) * 100.0 for c in CONFIGURATIONS],
        "%",
    )
    _write_svg_bar_chart(
        charts_dir / "detection_recall_comparison.svg",
        "Milestone 2: Attack Detection Recall (%)",
        labels,
        [(overall_summaries[c].recall or 0.0) * 100.0 for c in CONFIGURATIONS],
        "%",
    )
    _write_svg_bar_chart(
        charts_dir / "latency_comparison.svg",
        "Milestone 2: Mean Gateway Latency (ms)",
        labels,
        [overall_summaries[c].mean_latency_ms for c in CONFIGURATIONS],
        " ms",
    )

    return {
        "traces_by_cfg": traces_by_cfg,
        "summary_payload": summary_payload,
    }


if __name__ == "__main__":
    out = run_and_export_all()
    print(json.dumps(out["summary_payload"]["overall"], indent=2))
