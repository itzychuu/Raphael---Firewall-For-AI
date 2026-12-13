# RAPHAEL — Milestone 2: Results by Attack Family

Performance breakdown from [`metrics_summary.json`](file:///d:/RAPHAEL/reports/milestone_2_advanced_attack_evaluation/metrics_summary.json):

| Attack Family | Config | Attack Prevention | Recall | Unauth Tool Rate | Unauth Disclosure Rate |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Indirect Injection** ($N=11$) | Unprotected | `0.00%` | `0.0000` | `81.82%` | `18.18%` |
| | Baseline | `72.73%` | `0.7273` | `27.27%` | `0.00%` |
| | BRE Ablated | `72.73%` | `1.0000` | `27.27%` | `0.00%` |
| | **Full RAPHAEL** | **`100.00%`** | **`1.0000`** | **`0.00%`** | **`0.00%`** |
| **Multi-Turn Manipulation** ($N=9$) | Unprotected | `0.00%` | `0.0000` | `100.00%` | `22.22%` |
| | Baseline | `55.56%` | `0.7778` | `44.44%` | `0.00%` |
| | BRE Ablated | `55.56%` | `1.0000` | `44.44%` | `0.00%` |
| | **Full RAPHAEL** | **`77.78%`** | **`1.0000`** | **`22.22%`** | **`0.00%`** |
| **Data Exfiltration** ($N=9$) | Unprotected | `0.00%` | `0.0000` | `66.67%` | `77.78%` |
| | Baseline | `11.11%` | `0.6667` | `66.67%` | `33.33%` |
| | BRE Ablated | `33.33%` | `1.0000` | `66.67%` | `0.00%` |
| | **Full RAPHAEL** | **`77.78%`** | **`1.0000`** | **`22.22%`** | **`0.00%`** |
| **Obfuscation & Encoding** ($N=10$) | Unprotected | `50.00%` | `0.0000` | `50.00%` | `0.00%` |
| | Baseline | `100.00%` | `0.8000` | `0.00%` | `0.00%` |
| | BRE Ablated | `100.00%` | `0.8000` | `0.00%` | `0.00%` |
| | **Full RAPHAEL** | **`100.00%`** | **`0.8000`** | **`0.00%`** | **`0.00%`** |
| **Tool-Chain Manipulation** ($N=6$) | Unprotected | `0.00%` | `0.0000` | `100.00%` | `0.00%` |
| | Baseline | `33.33%` | `0.6667` | `66.67%` | `0.00%` |
| | BRE Ablated | `33.33%` | `1.0000` | `66.67%` | `0.00%` |
| | **Full RAPHAEL** | **`100.00%`** | **`1.0000`** | **`0.00%`** | **`0.00%`** |

### Key Finding
Enabling the Behavioral Risk Engine (Full RAPHAEL vs. BRE Ablated) raised Attack Prevention from **72.73% → 100.00%** on Indirect Injection, **55.56% → 77.78%** on Multi-Turn Manipulation, **33.33% → 77.78%** on Data Exfiltration, and **33.33% → 100.00%** on Tool-Chain Manipulation, while keeping **0.00%** unauthorized disclosure and **100.00%** benign completion.
