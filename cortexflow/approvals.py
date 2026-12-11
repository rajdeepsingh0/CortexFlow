"""Human-in-the-loop: high-impact actions (e.g. disabling a workflow) wait for a person to approve."""
from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path

HIGH_IMPACT = {"disable_workflow"}


class ApprovalError(Exception):
    pass


def default_path() -> str:
    return os.environ.get("CORTEXFLOW_APPROVALS", "cortexflow-approvals.json")


class ApprovalQueue:
    def __init__(self, path: str | None = None):
        self.path = Path(path or default_path())

    def _load(self) -> list[dict]:
        try:
            return json.loads(self.path.read_text())
        except (OSError, ValueError):
            return []

    def _save(self, items: list[dict]) -> None:
        try:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(items, indent=2))
            tmp.replace(self.path)
        except OSError as e:
            raise ApprovalError(f"cannot write approval queue {self.path}: {e}") from None

    def list(self, status: str | None = None) -> list[dict]:
        items = self._load()
        return [i for i in items if status in (None, i["status"])][::-1]

    def get(self, item_id: str) -> dict | None:
        return next((i for i in self._load() if i["id"] == item_id), None)

    def add(self, tool: str, args: dict, reason: str = "", evidence: list | None = None) -> dict:
        items = self._load()
        for i in items:  # do not ask twice for the same thing
            if i["status"] == "pending" and i["tool"] == tool and i["args"] == args:
                return i
        item = {"id": "ap-" + uuid.uuid4().hex[:8], "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "tool": tool,
                "args": args, "reason": reason[:500], "evidence": (evidence or [])[:5], "status": "pending",
                "decided_by": None, "decided_at": None, "result": None}
        self._save(items + [item])
        return item

    def decide(self, item_id: str, approve: bool, by: str = "reviewer") -> dict:
        items = self._load()
        for i in items:
            if i["id"] == item_id:
                if i["status"] != "pending":
                    raise ApprovalError(f"{item_id} is already {i['status']}")
                i.update(status="approved" if approve else "rejected", decided_by=(by or "reviewer")[:60],
                         decided_at=time.strftime("%Y-%m-%dT%H:%M:%S"))
                self._save(items)
                return i
        raise ApprovalError(f"unknown approval id {item_id}")

    def record_result(self, item_id: str, result: dict) -> None:
        items = self._load()
        for i in items:
            if i["id"] == item_id:
                i["result"] = result
        self._save(items)
