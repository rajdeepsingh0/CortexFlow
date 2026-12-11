# CortexFlow self-test
Mode: **rules only**, seed 0

| Set | Cases | Root-cause accuracy | Evidence grounding | Evidence coverage |
|---|---|---|---|---|
| HELD-OUT (honest) | 41 | **29/41 = 70.7%** | 100% | 61% |
| DEV (rules tuned here) | 39 | 39/39 = 100.0% | 100% | 97% |

Workflow malware: F1 **1.0** (precision 1.0, recall 1.0; 24 malicious / 30 benign).
Obfuscated workflows, rules only: 0/5 caught.
Log-theft detection: F1 **1.0** (12/12 caught, 0/12 false alarms).

## Held-out misses
| id | expected | got |
|---|---|---|
| f01 | network_flaky | unknown |
| f04 | network_flaky | unknown |
| f05 | runner_issue | timeout |
| f13 | timeout | unknown |
| f14 | dependency_error | unknown |
| f15 | dependency_error | unknown |
| f17 | dependency_error | unknown |
| f20 | missing_secret | unknown |
| f22 | permission_auth | infra_error |
| f24 | permission_auth | unknown |
| f26 | docker_error | permission_auth |
| f27 | infra_error | test_failure |
