"""Incident records: for every failure or attack, a written report of what happened, what the agent did and what is left."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from .redact import redact

STATUSES = {
    "auto-healing": "The agent started a fix and is waiting for the result",
    "auto-resolved": "The agent fixed it by itself and verified the result",
    "fix-proposed": "The agent prepared a fix (pull request) - a person must review and merge",
    "needs-human": "A person must act (see the checklist)",
    "awaiting-admin": "Waiting for the Admin to approve a critical action",
    "closed": "Closed by a person",
}


class IncidentStore:
    def __init__(self, folder: str | None = None):
        self.dir = Path(folder or os.environ.get("CORTEXFLOW_INCIDENTS", "incidents"))

    def _file(self, iid: str) -> Path:
        return self.dir / f"{iid}.json"

    def _save(self, inc: dict) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        self._file(inc["id"]).write_text(json.dumps(inc, indent=2))
        (self.dir / f"{inc['id']}.md").write_text(to_markdown(inc))

    def create(self, title: str, severity: str, kind: str, trigger: str, run_id=0, category: str = "", root_cause: str = "",
               evidence: list | None = None, simulated: bool = False) -> dict:
        self.dir.mkdir(parents=True, exist_ok=True)
        base = "INC-" + time.strftime("%Y%m%d-%H%M%S")
        iid, n = base, 1
        while self._file(iid).exists():
            n += 1
            iid = f"{base}-{n}"
        inc = {"id": iid, "created": time.strftime("%Y-%m-%d %H:%M:%S"), "title": redact(title)[:200], "severity": severity,
               "kind": kind, "trigger": trigger, "run_id": run_id, "category": category, "root_cause": redact(root_cause)[:600],
               "evidence": [redact(e)[:200] for e in (evidence or [])][:4], "status": "needs-human", "simulated": simulated,
               "timeline": [], "human_actions": [], "fix": "", "followup": {}}
        self._save(inc)
        return inc

    def get(self, iid: str) -> dict | None:
        try:
            return json.loads(self._file(iid).read_text())
        except (OSError, ValueError):
            return None

    def list(self) -> list[dict]:
        out = []
        for f in sorted(self.dir.glob("INC-*.json")) if self.dir.exists() else []:
            try:
                out.append(json.loads(f.read_text()))
            except ValueError:
                pass
        return out[::-1]

    def update(self, iid: str, actor: str = "agent", action: str = "", detail: str = "", status: str | None = None, **fields) -> dict:
        inc = self.get(iid)
        if inc is None:
            raise KeyError(iid)
        if status:
            inc["status"] = status
        inc.update(fields)
        if action:
            inc["timeline"].append({"ts": time.strftime("%H:%M:%S"), "actor": actor, "action": action, "detail": redact(detail)[:400]})
        self._save(inc)
        return inc


def to_markdown(inc: dict) -> str:
    sim = "  \n> SIMULATION: no real GitHub repository was touched." if inc.get("simulated") else ""
    o = [f"# {inc['id']} - {inc['title']}", f"**Severity:** {inc['severity']}  |  **Status:** {inc['status']} - {STATUSES.get(inc['status'], '')}  ",
         f"**Detected:** {inc['created']}  |  **Trigger:** {inc['trigger']}  |  **Run:** {inc['run_id']}{sim}", "",
         "## What happened", inc["root_cause"] or "(pending)", ""]
    if inc["evidence"]:
        o += ["Evidence (verified against the log):", "```"] + inc["evidence"] + ["```", ""]
    o += ["## What the agent did"] + [f"- `{e['ts']}` **{e['actor']}**: {e['action']}" + (f" - {e['detail']}" if e["detail"] else "")
                                       for e in inc["timeline"]] + [""]
    if inc["fix"]:
        o += ["## How it was fixed", inc["fix"], ""]
    if inc["human_actions"]:
        o += ["## A person must do (the agent cannot)"] + [f"- [ ] {a}" for a in inc["human_actions"]] + [""]
    return "\n".join(o)
