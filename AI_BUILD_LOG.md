# AI Build Log - how AI helped build CortexFlow

This project was built by Team Cipher **with Claude (Anthropic) as the coding assistant**, and the running product
calls the Anthropic Messages API for log analysis and workflow review. This log is an honest record of where AI helped,
what it got wrong, and what people still had to verify.

## 1. AI inside the product
| Where | What the LLM does | Guardrail |
|---|---|---|
| Failed-run log analysis | Root cause, fix steps, "transient?", "security suspected?", quotes exact evidence lines | Secrets redacted first; quotes verified against the log; no evidence = confidence capped; rules cannot be overridden |
| Workflow review | Second opinion on obfuscated workflows | Can only ADD a finding |
| Autonomous agent (`--llm`) | Chooses tools in a loop | Same Toolbox guardrails; quarantine needs human approval; retry cap; audit log |

## 2. AI used to build it
| Stage | What the AI produced | What people did |
|---|---|---|
| 1 Understand the incident | Searched public reports of the May 2026 Megalodon campaign, explained it, extracted indicators | Team chose the incident and the Track B scope |
| 2 Architecture | observe-decide-act-record, rules + LLM hybrid, dry-run default | Team approved the design |
| 3 First build | Detectors, failure classifier, GitHub client, agent, CLI, workflows, fixtures, tests | Team ran and reviewed the code |
| 4 Packaging | Dockerfile, compose, Windows launchers, dashboard, 10-slide deck | Team ran it on Windows with Docker Desktop |
| 5 Hardening | Wider rules, LLM client with retries/fallback/readable errors, status card | Team reported the real errors (TLS, port, status card) from their machine |
| 6 Rubric + Track B pass | Held-out set written before tuning, evaluation harness, redaction, approvals, blast radius | Team supplied the judging rubric |
| 7 Rebuild | After the AI's working folder was lost in a session reset, the whole project was rewritten from scratch, re-tested and the numbers re-measured | Team re-ran the checks on their own machine |
| 8 Self-healing | After the team asked that the agent fix issues itself (not only suggest): playbooks, LLM patches with validation, verify-and-rollback, PR path, demo apps, tests | A person reviews and merges each patch (it arrives as a pull request) |
| 9 Incident response | After the team asked for automatic handling of failed runs at any time: incident reports, email notifications, Admin approval with a key, secrets always left to humans, a 24/7 watcher, a simulated failed run | People set the email recipients, SMTP and the Admin key |
| 10 Policy refinement | Per the team's feedback: blocking needs no approval, the Admin approves only secret changes (revoke), results clear between scenarios, 25 curated industry scenarios replace the older samples, crypto-related test cases removed | Team chose the policy |
| 11 Dashboard behaviour | A transient failure pasted into the dashboard used to end in 'needs a person' because no GitHub was connected; now the loop runs on a labelled stand-in so it heals visibly, and each scenario starts on a blank page | Team found it while testing |
| 12 Live GitHub demo | A demo pipeline whose five scenarios fail for real reasons (flaky network on attempt 1 only, missing dependency, failing test, missing secret), inert attack files, a guide and a push script; the dependency repair learned to find a requirements file in a sub-folder, and the verify command receives the failed log | People push the demo repo and run each scenario |

We do not claim a time saving: the team did not measure one.

## 3. Mistakes found and fixed
| Problem | Fix |
|---|---|
| Nested f-string quotes only valid on Python 3.12 | Temporary variables |
| `apt-get` exit 100 inside Docker | git made optional, DNS settings |
| Port 8080 in use | `DASHBOARD_PORT` |
| "LLM not involved" report | Status card, usage line, precise errors, model fallback |
| `127.0.0.1` calls looked like exfiltration | Loopback/private IPs ignored |
| `ENOTFOUND` matched inside `ModuleNotFoundError` | Word boundaries |
| Rule tuning did not generalise (dev up, held-out flat) | Reported honestly; LLM is the generalising layer, gated by verified evidence |
| A log showing secret theft was first advised "safe to retry" because it also contained a timeout | Security findings now override the diagnosis; fix advice says do not re-run |
| Dashboard script broke after the self-healing panel was added (page stuck on "checking...") because of wrong escaping | Fixed; added a test that syntax-checks the page script and a real-browser check |
| A flaky-network test showed a code-bug report about discounts: the 'run project tests' button ignores the loaded scenario, and the agent had never been shown the source file (only the test file was in the traceback) | Button renamed and explained; the agent now follows imports from the failing test; a test covers it |
| A verify script ran every check, so a correct dependency repair was rolled back because an unrelated test failed | The failed log is passed to the verify command (`CORTEXFLOW_FAILED_LOG`) so only the broken part is checked |
| **Process error:** after the AI's workspace reset, a shell command with a failed `cd` overwrote the previously delivered project zip with an empty one | Disclosed to the team; project rebuilt; earlier downloaded copies were unaffected |

## 4. Verified vs not verified
Verified in the build environment: 21 automated test groups (including a local fake LLM server covering model fallback,
bad key, call limit and rejection of invented evidence), the 56-case bench, and the self-test (`docs/eval-report.md`).
**Not verified by the AI:** real calls to the Anthropic API, a real Docker build, real GitHub runs (no internet in the
build sandbox). The team's own runs of `ai-check.bat` (LLM connection) and the live dashboard worked; the LLM-assisted held-out score and a full live GitHub run are not yet measured.

## 5. Human-only responsibilities
Choosing scope, supplying real failure logs, keeping the API key only in the local `.env`, setting GitHub environment
reviewers, rotating real secrets, and approving each quarantine.
