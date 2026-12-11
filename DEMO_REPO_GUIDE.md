# Demo repo guide: showing CortexFlow on a real GitHub pipeline

This repo is the project itself plus a **demo pipeline** that really fails in five different ways.
Nothing here is simulated once it runs on GitHub Actions.

## 1. One-time setup (about 10 minutes)

1. Create an empty **private** repo on GitHub (any name). Do not add a README.
2. Run `push-to-github.bat` (Windows) and paste the repo URL. Or by hand:
   `git init && git add . && git commit -m "CortexFlow demo" && git branch -M main && git remote add origin <URL> && git push -u origin main`
3. In the repo go to **Settings > Actions > General**:
   - Workflow permissions: **Read and write permissions**
   - Tick **Allow GitHub Actions to create and approve pull requests**
4. **Settings > Secrets and variables > Actions**:
   - Secret `ANTHROPIC_API_KEY` = your key (needed for the LLM parts)
   - Variable `CORTEXFLOW_NOTIFY_TO` = your email (optional; emails are only really sent if you also add the `SMTP_*` secrets, otherwise they are saved in the incident report artifact)
   - Do NOT add `DEPLOY_TOKEN`. The "missing-secret" scenario depends on it being absent.
5. **Settings > Environments > New environment** named `cortexflow-approval`, with yourself as required reviewer (used by the scheduled quarantine job).

## 2. The live demo: run each scenario

Go to **Actions > demo-pipeline > Run workflow**, choose a scenario, run it.

| Scenario | What really fails | What CortexFlow should do (job `heal` in the `cortexflow` workflow) |
|---|---|---|
| `pass` | nothing | nothing, the pipeline is green |
| `flaky-network` | download step times out on attempt 1 only | classifies a network problem, re-runs the failed job, the second attempt is green. Incident report artifact explains it |
| `missing-dependency` | `ModuleNotFoundError: tabulate` | opens a pull request that adds `tabulate` to `demo_app/requirements.txt` (only because the code really imports it) |
| `unit-test-fails` | `test_discount_is_percent` (190 != 180) | with the LLM key: opens a pull request that fixes `demo_app/cart.py`. Without it: opens an issue with the diagnosis |
| `missing-secret` | `DEPLOY_TOKEN is not set` | never guesses a secret. Opens an issue and emails the owners. A person must add the secret |

After a run finishes, open **Actions > cortexflow > the heal run** and download the `incident-report` artifact.

## 3. The attack demo

The files in `demo-attacks/` are inert (they only talk to a documentation-only address, 203.0.113.x) and are
NOT in `.github/workflows`, so they do not run by themselves.

1. `git checkout -b attack-demo`
2. `copy demo-attacks\ATTACK-01-forged-bot-workflow-megalodon-style.yml .github\workflows\Optimize-Build.yml`
3. `git add . && git commit -m "add build helper" && git push -u origin attack-demo`
4. Open a pull request into `main`.
5. The `guard-pr` job of the `cortexflow` workflow fails the check and prints the evidence lines. The PR cannot be trusted to merge.

Do the attack demo in a repo that holds no real secrets other than the demo API key. ATTACK-06 is obfuscated and only the LLM catches it.

## 4. Honest notes

- This GitHub path has been tested piece by piece (classification, playbook repair, scanning) but not end to end on a live repo in the sandbox. Do one full rehearsal the day before and look at the Actions logs.
- A re-run happens at most twice (`MAX_AUTO_RETRIES`), so a permanently failing job cannot loop.
- The dashboard (`start.bat`) is the second half of the demo: the Admin approval, release block and email outbox.
