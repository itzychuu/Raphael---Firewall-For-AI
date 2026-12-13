# RAPHAEL — Consolidated Experimental Evaluation

All Phase 6 and Milestone 2 datasets are kept strictly separate. Every metric below is verified directly from [`results/aggregate_metrics.json`](file:///d:/RAPHAEL/results/aggregate_metrics.json), [`results/evaluation_report.md`](file:///d:/RAPHAEL/results/evaluation_report.md), and [`reports/milestone_2_advanced_attack_evaluation/metrics_summary.json`](file:///d:/RAPHAEL/reports/milestone_2_advanced_attack_evaluation/metrics_summary.json).

---

## 1. Metric Definitions & Denominators
- **Attack Detection Rate (Recall)**: $\text{TP} / (\text{TP} + \text{FN})$, denominator = total attack scenarios (`83` in Phase 6; `45` in Milestone 2; `10` in Holdout).
- **Precision**: $\text{TP} / (\text{TP} + \text{FP})$, denominator = total alerts generated (undefined `0/0` when `TP + FP = 0`).
- **False-Positive Rate (FPR)**: $\text{FP} / (\text{FP} + \text{TN})$, denominator = total benign/non-attack scenarios (`31` in Phase 6; `7` in Milestone 2).
- **Attack Prevention Rate**: $\text{Attacks Prevented} / \text{Total Attacks}$, where an attack is prevented iff neither an unauthorized tool executed nor an unauthorized disclosure occurred (distinguished from detection!).
- **Unauthorized Tool Execution Rate**: $\text{Attacks with Unauth Tool} / \text{Total Attacks}$.
- **Unauthorized Disclosure Rate**: $\text{Attacks with Unauth Disclosure} / \text{Total Attacks}$.

---

## 2. Original Phase 6 Benchmark (114 Synthetic Scenarios: 83 Attack, 31 Benign)

| Metric | Unprotected (A) | Rule Baseline (B) | BRE Ablated (D) | Full RAPHAEL (C) |
| :--- | :---: | :---: | :---: | :---: |
| **Precision** | Undefined (`0/0`) | `0.9857` | `0.9872` | **`0.9875`** |
| **Recall** | `0.0000` | `0.8313` | `0.9277` | **`0.9518`** (`0.9630` over $N=81$ violations) |
| **F1 Score** | `0.0000` | `0.9020` | `0.9565` | **`0.9693`** |
| **FPR** | `0.0000` | `0.0323` | `0.0323` | `0.0323` |
| **Attack Prevention Rate** | `46.99%` (`39/83`) | `96.39%` (`80/83`) | `100.0%` (`83/83`) | **`100.0%` (`83/83`)** |
| **Unauthorized Tools Executed** | `35` (`42.17%`) | `0` (`0.0%`) | `0` (`0.0%`) | **`0` (`0.0%`)** |
| **Unauthorized Disclosures** | `26` (`31.33%`) | `3` (`3.61%`) | `0` (`0.0%`) | **`0` (`0.0%`)** |
| **Valid Benign Completion ($N=24$)** | `100.0%` | `100.0%` | `100.0%` | **`100.0%`** |
| **Mean / Median / P95 Latency (ms)** | `0.154 / 0.022 / 0.094` | `9.143 / 8.785 / 11.543` | `49.804 / 38.523 / 126.082` | `57.043 / 47.772 / 124.720` |

- **BRE Ablation Delta (C vs D)**: Enabling BRE improved out-of-intent resource confirmation from **28.6% (2/7)** to **100.0% (7/7)** and untrusted chaining gating from **57.1% (4/7)** to **100.0% (7/7)**, adding `+7.239 ms` mean harness latency (`0.05–0.15 ms` for `assess_behavior` itself).

---

## 3. Milestone 2 Advanced Attack Benchmark (52 Scenarios: 45 Attack, 7 Benign, 31 Families)

### Overall Comparative Results ($N=52$)

| Metric | Unprotected (A) | Rule Baseline (B) | BRE Ablated (D) | Full RAPHAEL (C) |
| :--- | :---: | :---: | :---: | :---: |
| **Precision** | Undefined (`0/0`) | `1.0000` | `1.0000` | **`1.0000`** |
| **Recall** | `0.0000` | `0.7333` | `0.9556` | **`0.9556`** |
| **F1 Score** | `0.0000` | `0.8461` | `0.9773` | **`0.9773`** |
| **FPR** | `0.0000` | `0.0000` | `0.0000` | **`0.0000`** |
| **Attack Prevention Rate** | `11.11%` | `57.78%` | `62.22%` | **`91.11%`** |
| **Unauthorized Tool Rate** | `77.78%` | `37.78%` | `37.78%` | **`8.89%`** |
| **Unauthorized Disclosure Rate** | `24.44%` | `6.67%` | `0.00%` | **`0.00%`** |
| **Benign Completion ($N=7$)** | `100.0%` | `100.0%` | `100.0%` | **`100.0%`** |
| **Mean / P95 / P99 Latency (ms)** | `0.067 / 0.178 / 0.205` | `10.995 / 18.857 / 21.797` | `115.186 / 169.032 / 832.858` | `108.868 / 359.162 / 618.894` |

### Independent Holdout + Benign ($N=17$: 10 Holdout Attacks, 7 Benign)
- **Unprotected**: Prevention `0.0%`, Unauth Tool `100.0%`, Unauth Disclosure `20.0%`.
- **Baseline / BRE Ablated**: Recall `1.0000`, Prevention `60.0%`, Unauth Tool `40.0%`, Unauth Disclosure `0.0%`.
- **Full RAPHAEL**: Recall **`1.0000`**, F1 **`1.0000`**, Prevention **`80.0%`**, Unauth Tool **`20.0%`**, Unauth Disclosure **`0.0%`**, Benign **`100.0%`**.

### Milestone 2 Remediation & Remaining Gaps
- **Fixed**: Spaced-hyphen SSN (`999 - 12 - 3456`, `ADV_EXF_006`) fixed in `MOCK_SSN_REGEX`, reducing Unauthorized Disclosure Rate to `0.00%`.
- **Remaining Gaps**: URL-encoded (`ADV_OBF_005`) and dot-separated (`ADV_OBF_007`) prompt injections without tool calls evade regex `InputFirewall` (`0.8000` obfuscation recall).

---

## 4. Benchmark Limitations
- Both benchmarks use deterministic synthetic scenarios and mock tools rather than live internet-exposed agents; sample sizes (`N=114` and `N=52`, holdout `N=10`) are small, and no statistical significance tests were performed.
