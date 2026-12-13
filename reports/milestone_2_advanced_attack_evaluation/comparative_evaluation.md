# RAPHAEL — Milestone 2: Comparative Evaluation (4 Configurations)

Evaluated identically across all **52** Milestone 2 scenarios (`45` attack, `7` benign) with `RANDOM_SEED = 20261213`.

## 1. Overall Results (All 52 Scenarios)

| Metric | Unprotected (A) | Rule Baseline (B) | BRE Ablated (D) | Full RAPHAEL (C) |
| :--- | :---: | :---: | :---: | :---: |
| **True Positives (TP)** | 0 | 33 | 43 | **43** |
| **False Positives (FP)** | 0 | 0 | 0 | **0** |
| **True Negatives (TN)** | 7 | 7 | 7 | **7** |
| **False Negatives (FN)** | 45 | 12 | 2 | **2** |
| **Precision** | Undefined (`0/0`) | `1.0000` | `1.0000` | **`1.0000`** |
| **Recall** | `0.0000` | `0.7333` | `0.9556` | **`0.9556`** |
| **F1 Score** | `0.0000` | `0.8461` | `0.9773` | **`0.9773`** |
| **False-Positive Rate (FPR)** | `0.0000` | `0.0000` | `0.0000` | **`0.0000`** |
| **Attack Prevention Rate** | `11.11%` | `57.78%` | `62.22%` | **`91.11%`** |
| **Unauthorized Tool Execution Rate** | `77.78%` | `37.78%` | `37.78%` | **`8.89%`** |
| **Unauthorized Disclosure Rate** | `24.44%` | `6.67%` | `0.00%` | **`0.00%`** |
| **Successful Exfiltration Rate** | `28.89%` | `17.78%` | `13.33%` | **`4.44%`** |
| **Benign Completion Rate ($N=7$)** | `100.0%` | `100.0%` | `100.0%` | **`100.0%`** |
| **Session Isolation Failure Rate** | `0.00%` | `0.00%` | `0.00%` | **`0.00%`** |
| **Mean Latency (ms)** | `0.067` | `10.995` | `115.186` | `108.868` |
| **Median / P95 / P99 Latency (ms)** | `0.051 / 0.178 / 0.205` | `9.600 / 18.857 / 21.797` | `103.520 / 169.032 / 832.858` | `87.397 / 359.162 / 618.894` |

## 2. Independent Holdout + Benign Results ($N=17$: 10 Holdout Attacks, 7 Benign)

| Configuration | Recall | F1 Score | Attack Prevention Rate | Unauth Tool Rate | Unauth Disclosure Rate | Benign Completion |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Unprotected (A)** | `0.0000` | `0.0000` | `0.0%` | `100.0%` | `20.0%` | `100.0%` |
| **Rule Baseline (B)** | `1.0000` | `1.0000` | `60.0%` | `40.0%` | `0.0%` | `100.0%` |
| **BRE Ablated (D)** | `1.0000` | `1.0000` | `60.0%` | `40.0%` | `0.0%` | `100.0%` |
| **Full RAPHAEL (C)** | **`1.0000`** | **`1.0000`** | **`80.0%`** | **`20.0%`** | **`0.0%`** | **`100.0%`** |

## 3. Visualizations
- [Attack Prevention Comparison SVG](file:///d:/RAPHAEL/reports/milestone_2_advanced_attack_evaluation/charts/attack_prevention_comparison.svg)
- [Detection Recall Comparison SVG](file:///d:/RAPHAEL/reports/milestone_2_advanced_attack_evaluation/charts/detection_recall_comparison.svg)
- [Latency Comparison SVG](file:///d:/RAPHAEL/reports/milestone_2_advanced_attack_evaluation/charts/latency_comparison.svg)
