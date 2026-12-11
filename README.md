# CortexFlow
### Agentic AI for CI/CD Reliability

**Hackathon Submission | Team Cipher | Track B**

> Pipelines that heal themselves, and block attacks the moment they appear.

---

## 1. The Problem We're Solving

A CI/CD pipeline fails at any hour: after a push, on a pull request, on a schedule, or by hand. Most failures are ordinary (a network blip, a missing dependency, a flaky runner, a failing test) and are noticed hours later by whoever checks. Engineering teams then spend time:
- Reading logs across several stages to find the root cause.
- Telling genuine failures from transient ones.
- Deciding whether it is configuration, dependencies, infrastructure or application code.
- Deciding the right corrective action, and doing it.

A failed run can also be an **attack**. The design is inspired by the May 2026 *Megalodon* GitHub Actions supply-chain campaign: forged "bot" commits added a workflow that sent repository secrets to an attacker's server. Blindly re-running such a job makes things worse.

**The challenge is not just detecting failures. It is understanding them, fixing what is safe to fix, and stopping what is dangerous.**

## 2. Introducing CortexFlow

**CortexFlow is an agentic AI guard for GitHub Actions. It diagnoses every failed run with evidence from the log, repairs or retries what is safe, blocks attacks immediately, writes an incident report and emails the right people. A human is asked only for the one critical step: changing a secret.**

The loop is **observe, decide, act, record**, in three capabilities:

- **Detect:** failed runs, malicious workflows and leaked secrets.
- **Analyze:** root cause, the failing step, and the exact log lines that prove it.
- **Act and record:** re-run, repair (verified, or as a pull request), block, harden; then a written incident and an email.

## 3. Key Capabilities

| Capability | Description |
|---|---|
| Intelligent failure analysis | Classifies a failed run (network, dependency, test, build, timeout, permission, missing secret, runner, security threat...) and points to the failing step. |
| Root-cause investigation | Rules give a fast, deterministic first answer; the LLM handles unfamiliar failures. |
| Agentic workflow | One shared toolbox of actions driven by a deterministic **RuleAgent** or an **LLMAgent** that chooses tools in a loop. |
| LLM-assisted reasoning | The LLM explains complex failures, reviews obfuscated workflows and proposes minimal code patches. |
| Grounded recommendations | Every quoted evidence line must exist in the log. Invented quotes are dropped and confidence is capped; an unproven diagnosis is labelled **UNVERIFIED**. |
| Self-healing | Re-runs transient failures (max 2); adds a missing dependency only if the code imports it; adds `timeout-minutes`; applies an LLM patch only if a verify command passes, otherwise rolls it back; on GitHub the repair is a **pull request**. |
| Attack response | An attack or leaked secret blocks the pipeline at once (cancel run, disable workflow, reversible), with no approval. |
| Incident reports and email | Every incident gets a written report (what happened, evidence, timeline, how it was fixed, what people must do) and an email: owners always, security team and admins for attacks (URGENT). |
| Admin approval | Only for critical secret changes: the Admin approves revoking each exposed secret. The Admin can also release a block. |
| Security validation | Tested against obfuscated and adversarial inputs, including a fake LLM that invents evidence. |

## 4. How CortexFlow Works

**Step 1 – Input and failure identification.** A failed run (log from GitHub, a pasted log, or a workflow file) enters through the GitHub Actions workflow, the watcher, the CLI or the dashboard.

**Step 2 – Context extraction and redaction.** Relevant lines and the failing step are extracted. Secrets are masked before any text goes to the LLM, an issue or an email.

**Step 3 – Intelligent analysis.** Deterministic rules classify the failure and scan for attack patterns, with a blast-radius estimate of what an attacker could reach.

**Step 4 – LLM-assisted investigation.** The LLM interprets unfamiliar failures and reviews workflows. It can only **add** an alarm, never remove a rule finding.

**Step 5 – Guarded action.** Guardrails in code decide what is allowed (table below): re-run, repair, block, harden, open an issue.

**Step 6 – Record and notify.** An incident report, an audit log entry and an email. Anything that needs a person lists the exact steps.

### Architecture

![CortexFlow architecture](docs/architecture.png)

CI/CD failure input, log and context processing with redaction, rule-based detection plus LLM review, guardrails (evidence grounding, retry cap, dry-run), the actions (re-run, verified repair or pull request, block), the Admin gate for secrets, and the incident report with email and audit log.

### Guardrails (enforced in code, not in prompts)

| Guardrail | What it does |
|---|---|
| Dry-run by default | Nothing changes on GitHub unless you pass `--apply` |
| Block first, Admin only for secrets | Attacks block the pipeline at once (reversible, no approval); the Admin approves only the revoking of exposed secrets and can release a block. In the CLI `scan --heal` mode, disabling still waits for approval |
| Evidence grounding | Every quoted evidence line must exist in the log; invented quotes are dropped and confidence is capped; no verified line = **UNVERIFIED** |
| Rules cannot be overridden | The LLM can add an alarm, never remove a rule finding; it can change a weak rule result only with verified evidence at confidence >= 0.7 |
| Safe retries | At most 2, only for transient failures, never when the log contains a security finding |
| Validated repairs | Edits stay inside the repo, match exactly once, never touch secrets, permissions or the guard itself, and add no network-and-shell patterns |
| Self-protection | The guard never disables its own workflow |
| Redaction | Secrets are masked before any text goes to the LLM, an issue or an email |
| Secrets stay with people | The agent never sees or creates secret values |
| Audit log and cost cap | Every action is recorded (`--audit-file`); `CORTEXFLOW_MAX_CALLS` limits LLM calls |

### What the agent does on its own

| Failure | Action |
|---|---|
| Transient (network, runner) | Re-runs only the failed jobs (max 2) and confirms the re-run passed |
| Missing dependency | Adds it to `requirements.txt` only if the code really imports it (blocks look-alike package injection) |
| Hanging job | Adds `timeout-minutes` to the workflow |
| Code or test failure | LLM patch, kept only if the verify command passes, otherwise rolled back (2 rounds, the second learns from the first) |
| On GitHub (`--apply --fix`) | Opens a pull request with the diff and evidence; never pushes to the default branch |
| Weak workflow (no timeout, broad permissions) | Hardens it and shows the diff |
| Attack or leaked secret | Blocks the pipeline immediately, opens an incident, emails the security team and Admin |
| Secret or password to change | Asks the Admin to approve revoking it; people create the new secret |

**25 curated scenarios** (`demo/scenarios/`, one click each in the dashboard): 14 standard pipeline failures, 9 attacks, 2 workflow-quality cases. Any other case is handled dynamically by the LLM. A test runs all 25 and checks the outcome.

## 5. Technology Stack

| Layer | Technology |
|---|---|
| Programming language | Python 3.10+, **standard library only (no packages to install)** |
| Agentic workflow | Own implementation: `Toolbox` of actions, `RuleAgent` and `LLMAgent` (`cortexflow/agent.py`), `Responder` for incidents |
| LLM integration | Anthropic Messages API called directly over HTTPS (default `claude-opus-5-5`, fallbacks, retries, call cap) |
| Backend | `ThreadingHTTPServer` dashboard and API (`cortexflow/web.py`), CLI (`cortexflow/cli.py`) |
| Frontend | One-page dashboard in plain HTML and JavaScript (`cortexflow/ui.py`) |
| Data processing | Python `re`, `json`, `difflib`, `subprocess` (verify command), `smtplib` (email) |
| Packaging and CI | Docker and Docker Compose, Windows `.bat` launchers, GitHub Actions workflows and a reusable Action |
| Version control | Git / GitHub |

## 6. Evaluation and Testing

CortexFlow is evaluated on labelled failure logs, with a **held-out set written before any rule tuning** to measure performance on unseen failures.

- Correct root-cause category (accuracy), and quality of evidence (**grounding**: every quoted line exists in the log).
- Performance on unseen cases (held-out) versus cases the rules were tuned on (development).
- Attack detection on generated malicious and benign workflows, and on logs that show secret theft.
- Resilience against obfuscated and adversarial input.

### Evaluation Results (rules only, seed 0; regenerate with `eval.bat`)

| Evaluation metric | Result |
|---|---|
| Held-out root-cause accuracy (41 unseen failures) | **29/41 = 70.7%** |
| Evidence grounding (held-out) | **100%** |
| Development set (rules were tuned here) | 39/39 = 100% |
| Workflow malware detection | F1 1.0 on 24 malicious / 30 benign **generated** workflows (from our own templates, so optimistic) |
| Log-theft detection | 12/12 caught, 0/12 false alarms |
| Obfuscated workflows, rules only (adversarial test) | **0/5 caught**: the known gap the LLM review is meant to cover |
| Regression bench | 56/56 |
| Automated tests | 21 test groups, including a fake LLM server (model fallback, bad key, call limit, rejection of invented evidence), the dashboard, self-healing and the incident and Admin flows |
| LLM-assisted held-out score | Not measured: the build environment had no internet, so the LLM path was tested only against a local fake of the API. Reproducible with `eval-ai.bat` |
| Adversarial test ATTACK-06 with the LLM | Not measured. Reproducible with `demo-attacks/ATTACK-06-obfuscated-needs-llm.yml` |

The gap between 100% (development) and 70.7% (held-out) is the honest finding: hand-written rules overfit. The held-out set was written by the same team that wrote the rules, so 70.7% is an upper-ish estimate for rules alone on truly unseen logs. Details and misses: `docs/TRACK_B_NOTES.md`, `docs/eval-report.md`.

### Reproducible Evaluation
1. `ai-check.bat`: checks the LLM connection.
2. `eval-ai.bat`: runs the evaluation with the LLM.
3. Results are written to `out/eval-report.md`. `eval.bat` runs it without the LLM, and `judge-eval.bat` scores a folder of your own labelled logs.

## 7. Security and Responsible AI

Integrating an LLM into an engineering workflow brings reliability and security risks. CortexFlow handles them in code:

- **Input validation:** logs are truncated, secrets redacted, and repair paths confined to the repository.
- **Prompt-injection awareness:** text inside a log is treated as data. The LLM can never remove a rule finding, retries are capped and a repair needs a passing check.
- **Grounded responses:** quoted evidence must exist in the log; otherwise the answer is labelled UNVERIFIED.
- **Controlled execution:** LLM output is never an authorized action by itself. Dry-run is the default, repairs go through validation and a verify command, and on GitHub they become pull requests.
- **Human oversight:** the Admin approves every secret revocation (constant-time key check; with no key set, Admin actions are disabled). A person merges every repair. Blocking is reversible and can be released.
- **Credential protection:** the API key lives only in a local `.env` (git-ignored). The agent never sees or creates secret values.
- **Honest labelling:** actions on the built-in GitHub stand-in are marked SIMULATION; an email that was not really sent says "saved-not-sent".

Adversarial tests: obfuscated attack workflows (0/5 caught by rules, which is why the LLM review exists) and a fake LLM that invents an evidence quote (rejected, confidence capped). Fixtures use documentation-only IP addresses and are inert.

## 8. Getting Started

### Prerequisites
- **Either** Docker Desktop (Windows, the provided `.bat` launchers) **or** Python 3.10+ (any OS). There is nothing to `pip install`.
- An Anthropic API key for the LLM features (optional: without it everything runs on rules only).
- Git is optional (only to push the demo repo).

### Quick Start – Under 15 Minutes

| Minutes | Step |
|---|---|
| 0-5 | Install Docker Desktop (skip if installed) and wait for "Engine running" |
| 5-7 | Unzip or clone the project and double-click `start.bat`. The first run builds the image (about 2-4 minutes) |
| 7-9 | Notepad opens `.env`: paste your key after `ANTHROPIC_API_KEY=`, save, run `start.bat` again. Never commit `.env` |
| 9-10 | Open http://localhost:8080 and click **Test LLM** (green means connected) |
| 10-13 | Pick sample **01 npm registry timeout** and click **Scan & auto-heal** (healed), then **21 forged bot workflow** (blocked) |
| 13-15 | Optional: `test.bat` (21 test groups), `bench.bat` (56 cases), `ai-check.bat`, `eval-ai.bat` |

**Without Docker, or on Mac / Linux** (tested from a clean unzip):
```
python -m cortexflow demo                 # 6 demos in the terminal
python -m cortexflow serve --port 8080    # dashboard at http://localhost:8080
python -m unittest discover -s tests      # 21 test groups
```
Set `ANTHROPIC_API_KEY` in your environment to enable the LLM. Docker on Mac / Linux: copy `.env.example` to `.env`, then `docker compose up dashboard`.

**Behind a company network that re-signs HTTPS** (error `CERTIFICATE_VERIFY_FAILED`): put the company root certificate in `certs/ca.pem` and set `CORTEXFLOW_CA_BUNDLE=/app/certs/ca.pem` in `.env`; see `certs/README.txt`.

### Using it
- **Dashboard:** drop a workflow or a failed-run log, or click a sample, then **Scan & auto-heal**. Every new scenario starts on a blank page. *Manual controls* keep each step as a separate button.
- **Real GitHub:** set `GITHUB_TOKEN` and `GITHUB_REPOSITORY` in `.env` so the same actions run on the real repository. Without them the dashboard runs the whole loop (re-run, block, report, email) on a built-in stand-in for GitHub, clearly labelled SIMULATION.
- **Email:** real sending needs `SMTP_HOST`, `SMTP_USER`, `SMTP_PASSWORD` and the `CORTEXFLOW_NOTIFY_*` recipients in `.env`; otherwise a copy is saved in `out/outbox/`.
- **Admin:** set `CORTEXFLOW_ADMIN_KEY` in `.env`; it is required to approve a secret revocation or release a block.
- **Watcher and workflow:** `watch.bat` checks GitHub every few minutes for failed runs; `.github/workflows/cortexflow.yml` reacts the moment a run fails.
- **Real project:** set `TARGET_REPO` in `.env`, save the failed log as `logs\failed.log`, run `fix-project.bat`.
- **Reusable Action:** `uses: <owner>/cortexflow@main` with `fail-on: high` blocks pull requests that add malicious workflows.

Other launchers: `demo.bat`, `incident-demo.bat`, `inject.bat` (make a failing log of any category), `analyze-log.bat`, `scan-folder.bat`, `approvals.bat`, `notify-test.bat`.

## 9. Repository Structure

```text
CortexFlow/
├── README.md
├── AI_BUILD_LOG.md             how AI helped build it, mistakes included
├── DEMO_REPO_GUIDE.md          live GitHub pipeline demo
├── .env.example                template; the real .env is never committed
├── cortexflow/                 the agent
│   ├── agent.py                Toolbox, RuleAgent, LLMAgent
│   ├── responder.py            incident response, Admin approval
│   ├── healer.py               self-healing: playbooks, patches, verify, rollback
│   ├── llm.py                  Anthropic API client, grounding, patch proposal
│   ├── detectors.py            attack rules and blast radius
│   ├── failures.py             failure classifier
│   ├── harden.py, redact.py, approvals.py, incidents.py, notify.py
│   ├── github_api.py, sim.py   GitHub client and the labelled stand-in
│   ├── web.py, ui.py, cli.py   dashboard, page, command line
│   └── evaluation.py, bench.py
├── demo/                       scenarios (25), labelled cases (56), fixtures
├── demo_app/, demo-attacks/    live GitHub demo pipeline and inert attack files
├── workspace/                  sample project with a real bug for self-healing
├── tests/                      21 test groups
├── docs/                       architecture.png, eval-report.md, TRACK_B_NOTES.md
├── .github/workflows/          ci.yml, cortexflow.yml (the guard), demo-pipeline.yml
├── action.yml                  reusable GitHub Action
├── Dockerfile, docker-compose.yml, *.bat
```

### GitHub Actions integration (`.github/workflows/`)

Three workflows run on GitHub. `cortexflow.yml` is the guard itself.

| Workflow | Runs when | What it does |
|---|---|---|
| `ci.yml` (**ci**) | every push and pull request | Runs the 21 test groups, the 56-case bench and the self-evaluation |
| `demo-pipeline.yml` (**demo-pipeline**) | started by hand ("Run workflow"), with a scenario to choose | A pipeline that fails for a real reason (flaky network, missing dependency, failing test, missing secret) or passes |
| `cortexflow.yml` (**cortexflow**) | a pull request that touches `.github/workflows/**`; a **ci** or **demo-pipeline** run finishes; every day at 03:17 UTC | The four jobs below |

| Job in `cortexflow.yml` | Trigger | Action |
|---|---|---|
| `guard-pr` | pull request that changes a workflow | Scans the change and **fails the check** at severity high or above, with the evidence lines. This stops a malicious workflow before it merges |
| `detect` | daily schedule | Scans the default branch for malicious or weak workflows; its verdict decides whether `quarantine` runs |
| `quarantine` | `detect` finds a critical or high verdict | Waits for a human to approve the `cortexflow-approval` environment, then disables the workflow |
| `heal` | a watched run finished with **failure** | `python -m cortexflow respond --apply --fix --verify "bash demo_app/verify.sh"`: diagnoses the run, re-runs transient failures, opens a pull request for a fixable one, blocks an attack, opens an issue, writes the incident report, sends the email, and uploads `incidents/` as the **incident-report** artifact |

Each job gets only the permissions it needs (`contents: read` by default; `heal` adds `actions`, `contents`, `pull-requests` and `issues` write).

**Set up in the repository** (Settings > Secrets and variables > Actions, and Settings > Actions > General):

| Where | Name | Purpose |
|---|---|---|
| Secret | `ANTHROPIC_API_KEY` | Turns on the LLM review and patches (without it the guard runs on rules) |
| Variables | `CORTEXFLOW_NOTIFY_TO`, `CORTEXFLOW_NOTIFY_SECURITY`, `CORTEXFLOW_NOTIFY_ADMIN` | Who gets the incident emails (owners, security team, Admin) |
| Secrets | `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD` | Real email sending (otherwise the email is saved in the incident report only) |
| Environment | `cortexflow-approval` with a required reviewer | The human approval before `quarantine` disables anything |
| Workflow permissions | read and write, and "allow GitHub Actions to create pull requests" | Lets `heal` open repair pull requests |
| Not set on purpose | `DEPLOY_TOKEN` | The `missing-secret` demo scenario depends on it being absent |

`GITHUB_TOKEN` is provided by GitHub. To watch workflows other than `ci` and `demo-pipeline`, add their names to `workflows:` under `workflow_run`. A re-run is limited to 2 attempts, so a job that keeps failing cannot loop. This workflow path was tested piece by piece but not end to end on a live repository; `DEMO_REPO_GUIDE.md` has the rehearsal steps.

## 10. Demo and Project Walkthrough

1. A pipeline run fails for a real reason (flaky network on the first attempt).
2. CortexFlow reads the log, finds the cause with quoted evidence, re-runs only the failed job, and the run goes green.
3. A missing dependency is fixed as a pull request that adds the package, only because the code imports it.
4. A forged bot workflow (Megalodon-style) is blocked at once; only the secret revocation waits for the Admin key.
5. Every step leaves an incident report and an email.
6. The evaluation shows the measured results and the limits.

The live GitHub demo pipeline (five scenarios that fail for real) is described in `DEMO_REPO_GUIDE.md`. Try it offline: `incident-demo.bat`, or the Simulate buttons in the dashboard.

**Demo video (2 min 33 s):** [`docs/CortexFlow-demo-video.mp4`](docs/CortexFlow-demo-video.mp4). It opens with what the solution does and the architecture, then shows the real dashboard: an ordinary failure healed, an attack blocked, and the Admin approving a secret revocation. The recording uses the built-in GitHub stand-in and rules only (no API key), and says so on screen.

**GitHub Repository:** https://github.com/rajdeepsingh0/cortexflow

## 11. Honest Limits and Future Scope

**Limits.** Pattern rules miss obfuscation, and the LLM review that covers it is not yet measured. The GitHub write path (re-run, pull request, secret deletion, real email) was tested piece by piece but not end to end on a live repository in the build environment. Logs are truncated before analysis.

**Future scope.**
- Jenkins, GitLab CI/CD and Azure DevOps adapters.
- Historical failure analysis and pattern recognition across runs.
- Correlation of failures across pipeline stages.
- Integration with incident-management platforms.
- Continuous evaluation of the agent on a team's own labelled logs (`judge-eval.bat`).

**Reuse.** The package has no dependencies; point `--path` at any checkout, or `--cases` at your own labelled logs.

## 12. Team

**Team Cipher**

Built with AI assistance (Anthropic's Claude) by Team Cipher; the analysis layer calls the Anthropic Messages API. See `AI_BUILD_LOG.md` for the full, honest record, including mistakes.

---

**Our vision: Less time investigating failures. More time building reliable software.**
