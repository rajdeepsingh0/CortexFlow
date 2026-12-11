"""Dashboard: paste/upload a workflow or a failed-run log, see the verdict, evidence and the agent's actions."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .agent import Toolbox, decide_and_execute
from .approvals import ApprovalError, ApprovalQueue
from .detectors import SEV, blast_radius, scan_text
from .llm import LLMClient, LLMError, review_workflow

import os
import shlex
import subprocess

DEMO = Path(__file__).resolve().parent.parent / "demo"
REPO = Path(os.environ.get("CORTEXFLOW_REPO", "/repo"))
ALLOWED_VERIFY = {"python", "python3", "pytest", "npm", "npx", "node", "go", "mvn", "gradle", "cargo", "make", "dotnet"}


def _verify_ok(cmd: str) -> list[str]:
    parts = shlex.split(cmd or "")
    if not parts or Path(parts[0]).name not in ALLOWED_VERIFY:
        raise ValueError("verify command must start with one of: " + ", ".join(sorted(ALLOWED_VERIFY)))
    return parts


def project_ci(verify: str) -> dict:
    if not REPO.is_dir():
        raise ValueError(f"project folder {REPO} is not mounted")
    r = subprocess.run(_verify_ok(verify), cwd=REPO, capture_output=True, text=True, timeout=180)
    out = "##[group]Run " + verify + "\n" + (r.stdout + r.stderr)[-6000:]
    if r.returncode:
        out += "\n##[error]Process completed with exit code %d." % r.returncode
    return {"ok": r.returncode == 0, "output": out}


def heal_project(text: str, verify: str, apply: bool, use_llm: bool) -> dict:
    if not REPO.is_dir():
        raise ValueError(f"project folder {REPO} is not mounted")
    if verify:
        _verify_ok(verify)
    c = LLMClient() if use_llm else None
    llm = c if c and c.available else None
    tb = Toolbox(repo_path=str(REPO), offline_log=text, llm=llm, heal=True, fix=apply, verify_cmd=verify or None,
                 approvals=ApprovalQueue())
    info = tb.classify_failure(0)
    from .healer import self_heal
    res = self_heal(tb, info, text, verify or None)
    after = project_ci(verify) if verify and res.get("status") == "healed" else None
    return {"diagnosis": info["summary"], "heal": {k: v for k, v in res.items() if k != "attempts"},
            "rolled_back": any(a.get("rolled_back") for a in res.get("attempts", [])), "after": after,
            "usage": llm.usage_line() if llm else None}


SIMS: dict = {}   # incident id -> SimGitHub (so the Admin button can act on a simulated incident)


def _stores():
    from .incidents import IncidentStore
    from .notify import Notifier
    return IncidentStore(), Notifier(), ApprovalQueue()


def simulate(scenario: str, use_llm: bool) -> dict:
    from .responder import Responder
    from .sim import SCENARIOS, SimGitHub
    if scenario not in SCENARIOS:
        raise ValueError("unknown scenario")
    store, notifier, queue = _stores()
    sim = SimGitHub(scenario)
    c = LLMClient() if use_llm else None
    llm = c if c and c.available else None
    tb = Toolbox(gh=sim, repo_path=str(DEMO / "sample_repo"), dry_run=False, llm=llm, approvals=queue, propose=True, heal=True)
    rs = Responder(tb, store, notifier, simulated=True)
    inc = rs.handle_failed_run(1001, "simulated run")
    SIMS[inc["id"]] = sim
    rs.follow_up()
    return {"incident": store.get(inc["id"]), "sim_calls": sim.calls, "usage": llm.usage_line() if llm else None}


def autopilot(body: dict) -> dict:
    """The main button: scan AND resolve in one go. A workflow is blocked or hardened; a failed-run log is healed or contained."""
    import re
    from .incidents import to_markdown
    from .responder import Responder
    from .sim import SimGitHub
    text, name = str(body.get("text", "")), str(body.get("name") or "pasted-workflow.yml")[:80]
    if not text.strip():
        raise ValueError("paste or drop a workflow or a failed-run log first")
    store, notifier, queue = _stores()
    c = LLMClient() if body.get("ai") else None
    llm = c if c and c.available else None
    gh, sim = None, None
    if os.environ.get("GITHUB_TOKEN") and os.environ.get("GITHUB_REPOSITORY"):
        from .github_api import GitHubClient
        gh = GitHubClient(os.environ["GITHUB_TOKEN"], os.environ["GITHUB_REPOSITORY"])
    is_wf = bool(re.search(r"^\s*jobs\s*:", text, re.M)) and "runs-on" in text
    if is_wf:
        if gh is None:  # no real GitHub: run the WHOLE path against the labelled stand-in
            sim = SimGitHub(workflow=f".github/workflows/{name}")
        tb = Toolbox(gh=gh or sim, repo_path=str(DEMO / "sample_repo"), dry_run=False, llm=llm, approvals=queue, propose=True)
        res = Responder(tb, store, notifier, simulated=sim is not None).handle_workflow(text, name, "manual scan (dashboard)")
        if sim is not None and res.get("incident"):
            SIMS[res["incident"]["id"]] = sim
        res.update(kind="workflow", markdown=to_markdown(res["incident"]) if res["incident"] else "")
        if gh is not None:
            res["enforcement"] = "on GitHub"
        res["usage"] = llm.usage_line() if llm else None
        return res
    repo = REPO if REPO.is_dir() else DEMO / "sample_repo"
    verify = str(body.get("verify") or "") or ("python -m unittest discover -s tests" if (repo / "tests").is_dir() else "")
    if verify:
        _verify_ok(verify)
    if gh is None:  # no real GitHub: the re-run / block happen on the labelled stand-in, so the full loop is visible
        sim = SimGitHub(log_text=text)
    tb = Toolbox(gh=gh or sim, repo_path=str(repo), dry_run=False, llm=llm, approvals=queue, propose=True, heal=True,
                 fix=REPO.is_dir() and bool(verify), verify_cmd=verify or None, offline_log=text if gh is not None else None)
    rs = Responder(tb, store, notifier, simulated=sim is not None)
    inc = rs.handle_failed_run(1001 if sim is not None else 0, "manual scan (dashboard)")
    if sim is not None:
        SIMS[inc["id"]] = sim
        rs.follow_up()
        inc = store.get(inc["id"])
    decision = {"auto-resolved": "healed", "fix-proposed": "fix-proposed", "auto-healing": "retry", "awaiting-admin": "blocked"}.get(inc["status"], "needs-human")
    if inc["kind"] == "security":
        decision = "blocked"
    return {"kind": "log", "decision": decision, "incident": inc, "markdown": to_markdown(inc), "usage": llm.usage_line() if llm else None}


def admin_decide(body: dict) -> dict:
    from .responder import admin_decision
    _admin_check(body)
    store, notifier, queue = _stores()
    item = queue.get(str(body.get("id")))
    tb = _executor(item["args"].get("incident", "")) if item else None
    return admin_decision(store, notifier, queue, str(body.get("id")), bool(body.get("approve")), str(body.get("by") or "admin")[:40], tb)


def _executor(incident_id: str):
    sim = SIMS.get(incident_id or "")
    if sim is not None:
        return Toolbox(gh=sim, dry_run=False)
    if os.environ.get("GITHUB_TOKEN") and os.environ.get("GITHUB_REPOSITORY"):
        from .github_api import GitHubClient
        return Toolbox(gh=GitHubClient(os.environ["GITHUB_TOKEN"], os.environ["GITHUB_REPOSITORY"]), dry_run=False)
    return None


def _admin_check(body: dict) -> None:
    import hmac
    key = os.environ.get("CORTEXFLOW_ADMIN_KEY", "")
    if not key:
        raise PermissionError("Admin actions are disabled: set CORTEXFLOW_ADMIN_KEY in .env first")
    if not hmac.compare_digest(str(body.get("admin_key", "")), key):
        raise PermissionError("Wrong Admin key")


def admin_release_block(body: dict) -> dict:
    from .responder import admin_release
    _admin_check(body)
    store, notifier, _ = _stores()
    iid = str(body.get("incident"))
    return admin_release(store, notifier, iid, str(body.get("by") or "admin")[:40], _executor(iid))


def selfheal_demo(use_llm: bool) -> dict:
    from .healdemo import run_selfheal_demo
    c = LLMClient() if use_llm else None
    llm = c if c and c.available else None
    return {"steps": run_selfheal_demo(llm), "llm": bool(llm), "usage": llm.usage_line() if llm else None}
MAX_BODY = 2_000_000


def analyze_workflow_text(text: str, use_llm: bool) -> dict:
    fs = scan_text(text, "uploaded.yml")
    out = {"findings": [f.to_dict() for f in fs][:30], "blast_radius": blast_radius(text), "ai": None}
    verdict = max((f.severity for f in fs), key=lambda s: SEV[s], default="none")
    if use_llm:
        c = LLMClient()
        if c.available:
            try:
                out["ai"] = review_workflow(c, text)
                if out["ai"]["verdict"] == "malicious" and SEV[verdict] < 3:
                    verdict = "high"
                out["usage"] = c.usage_line()
            except LLMError as e:
                out["ai"] = {"error": str(e)}
    out["verdict"] = verdict
    return out


def analyze_log_text(text: str, use_llm: bool) -> dict:
    c = LLMClient() if use_llm else None
    llm = c if c and c.available else None
    info = Toolbox(offline_log=text, llm=llm).classify_failure(0)
    info["usage"] = llm.usage_line() if llm else None
    return info


def samples() -> dict:
    """The 25 curated scenarios (demo/scenarios/manifest.json); anything else is handled dynamically by the LLM."""
    out = {}
    try:
        manifest = json.loads((DEMO / "scenarios" / "manifest.json").read_text())
    except (OSError, ValueError):
        return out
    for m in manifest:
        f = DEMO / "scenarios" / m["file"]
        if f.exists():
            out[f"{m['n']:02d}"] = {"kind": m["kind"], "text": f.read_text(), "name": m["file"], "group": m["group"], "title": f"{m['n']}. {m['title']}", "expect": m["expect"]}
    return out


from .ui import PAGE  # noqa: E402


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, obj, code=200, ctype="application/json"):
        data = obj.encode() if isinstance(obj, str) else json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        from urllib.parse import parse_qs, urlparse
        u = urlparse(self.path)
        path, q = u.path, parse_qs(u.query)
        since = (q.get("since") or [""])[0].replace("T", " ")
        newer = lambda ts: not since or str(ts).replace("T", " ") >= since
        if path == "/api/now":
            import time
            return self._send({"now": time.strftime("%Y-%m-%d %H:%M:%S")})
        if path == "/":
            return self._send(PAGE, 200, "text/html")
        if path == "/health":
            return self._send({"ok": True})
        if path == "/api/status":
            c = LLMClient()
            return self._send({"llm_key": c.available, "model": c.model, "key_hint": c.key_hint})
        if path == "/api/llm-check":
            ok, msg = LLMClient().check()
            return self._send({"ok": ok, "message": msg})
        if path == "/api/approvals":
            return self._send({"items": [i for i in ApprovalQueue().list() if newer(i["ts"])]})
        if path == "/api/incidents":
            return self._send({"items": [i for i in _stores()[0].list() if newer(i["created"])][:30]})
        if path == "/api/incident":
            from .incidents import to_markdown
            iid = self.path.split("id=")[-1]
            inc = _stores()[0].get(iid.replace("%2F", ""))
            return self._send({"markdown": to_markdown(inc), "incident": inc} if inc else {"error": "unknown incident"}, 200 if inc else 404)
        if path == "/api/outbox":
            return self._send({"items": [m for m in _stores()[1].history() if newer(m["ts"])]})
        if path == "/api/samples":
            return self._send(samples())
        self._send({"error": "not found"}, 404)

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                return self._send({"error": "too large"}, 413)
            body = json.loads(self.rfile.read(n) or b"{}")
            if self.path == "/api/scan":
                return self._send(analyze_workflow_text(str(body.get("text", "")), bool(body.get("ai"))))
            if self.path == "/api/log":
                return self._send(analyze_log_text(str(body.get("text", "")), bool(body.get("ai"))))
            if self.path == "/api/selfheal-demo":
                return self._send(selfheal_demo(bool(body.get("ai", True))))
            if self.path == "/api/project-ci":
                return self._send(project_ci(str(body.get("verify", ""))))
            if self.path == "/api/heal":
                return self._send(heal_project(str(body.get("text", "")), str(body.get("verify", "")),
                                               bool(body.get("apply")), bool(body.get("ai", True))))
            if self.path == "/api/autopilot":
                return self._send(autopilot(body))
            if self.path == "/api/simulate":
                return self._send(simulate(str(body.get("scenario")), bool(body.get("ai"))))
            if self.path == "/api/release-block":
                return self._send(admin_release_block(body))
            if self.path == "/api/approvals/decide":
                return self._send(admin_decide(body))
            self._send({"error": "not found"}, 404)
        except PermissionError as e:
            self._send({"error": str(e)}, 403)
        except ApprovalError as e:
            self._send({"error": str(e)}, 400)
        except (ValueError, KeyError) as e:
            self._send({"error": f"bad request: {e}"}, 400)
        except Exception as e:  # never crash the server on one bad request
            self._send({"error": f"internal error: {e}"}, 500)


def make_server(host="127.0.0.1", port=0):
    return ThreadingHTTPServer((host, port), Handler)


def serve(host="0.0.0.0", port=8080):
    srv = make_server(host, port)
    print(f"CortexFlow dashboard on http://{host}:{port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
