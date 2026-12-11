"""An in-memory stand-in for GitHub, used by the incident demo so the WHOLE agent path runs with no internet.
It behaves like the real client; every result it produces is labelled SIMULATION in the incident."""
from __future__ import annotations

from pathlib import Path

DEMO = Path(__file__).resolve().parent.parent / "demo"

SCENARIOS = {
    "network": {"title": "Pipeline failed (registry timeout)", "log": "failed_run_network.log", "workflow": ".github/workflows/build.yml"},
    "tests": {"title": "Pipeline failed (tests)", "log": "failed_run_tests.log", "workflow": ".github/workflows/build.yml"},
    "attack": {"title": "Pipeline failed (suspicious activity)", "log": "failed_run_suspicious.log", "workflow": ".github/workflows/Optimize-Build.yml"},
}


class SimGitHub:
    is_sim = True

    def __init__(self, scenario: str | None = None, log_text: str | None = None, workflow: str = ".github/workflows/pipeline.yml"):
        sc = SCENARIOS[scenario] if scenario else {"workflow": workflow}
        self.scenario = scenario or "custom"
        self.log_text = log_text if log_text is not None else ((DEMO / sc["log"]).read_text() if "log" in sc else "")
        self.workflow = sc["workflow"]
        self.runs = {1001: {"id": 1001, "event": "push", "name": "build", "path": sc["workflow"], "run_attempt": 1,
                            "conclusion": "failure", "status": "completed", "html_url": "(simulated)"}}
        self.calls: list[str] = []
        self.issues: list[dict] = []
        self.disabled: list[str] = []

    def get_run(self, run_id):
        return self.runs[run_id]

    def get_run_log(self, run_id, max_chars=60000):
        return self.log_text

    def rerun_failed_jobs(self, run_id):
        self.calls.append(f"rerun {run_id}")
        r = self.runs[run_id]
        r.update(run_attempt=r["run_attempt"] + 1, conclusion="success", status="completed")  # the blip is gone on retry
        return {"ok": True}

    def cancel_run(self, run_id):
        self.calls.append(f"cancel {run_id}")
        return {"ok": True}

    def disable_workflow(self, wf):
        self.calls.append(f"disable {wf}")
        self.disabled.append(wf)
        return {"ok": True}

    def delete_secret(self, name):
        self.calls.append(f"delete-secret {name}")
        return {"ok": True}

    def list_secret_names(self):
        return ["AWS_SECRET_ACCESS_KEY", "NPM_TOKEN"]

    def enable_workflow(self, wf):
        self.calls.append(f"enable {wf}")
        self.disabled = [w for w in self.disabled if w != wf]
        return {"ok": True}

    def list_open_issues(self, label="cortexflow"):
        return self.issues

    def create_issue(self, title, body, labels):
        self.issues.append({"title": title})
        return {"number": len(self.issues), "html_url": f"(simulated issue #{len(self.issues)})"}

    def list_failed_runs(self, per_page=20):
        return [r for r in self.runs.values() if r["conclusion"] == "failure"]
