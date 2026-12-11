# Track B notes - root-cause accuracy and evidence grounding

**Method.** 41 failures (`FAILURES_V2`) were written before the rules were tuned; 39 more (`FAILURES`) were used to tune.
Each case is a realistic GitHub Actions log with a known category and a known key error line.

**Metrics.**
- *Root-cause accuracy*: predicted category equals the injected one.
- *Evidence grounding*: share of quoted evidence lines that really exist in the log (the guard drops the rest).
- *Evidence coverage*: share of cases whose evidence contains the key error line.

**Result (rules only).** Held-out 29/41 = 70.7%; dev 39/39. Misses are logs whose wording the rules do not know
(for example yarn `EAI_AGAIN`, `wait-for-it` timeouts, `Could not find gem`, gcloud `PERMISSION_DENIED`) and two
cascades picked the wrong layer. That is expected: the LLM is the generalising layer.

**Cascades.** When a dependency or network error precedes build/test errors, the upstream cause is reported
(`CAUSAL_ORDER`). Recovered warnings are down-weighted, so a "retrying" warning above a real test failure does not win.

**Bring your own failures.** `inject.bat <category>` writes a failing log; `judge-eval.bat` scores a folder of
`<category>__name.log` files, with or without the LLM.
