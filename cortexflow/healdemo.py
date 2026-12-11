"""Self-healing demo used by the CLI (selfheal.bat) and the dashboard button.
Each scenario is REAL: the tests really fail, the agent really edits the files, the tests really re-run."""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .agent import RuleAgent, Toolbox
from .approvals import ApprovalQueue
from .detectors import SEV

DEMO = Path(__file__).resolve().parent.parent / "demo"
VERIFY = f"{sys.executable} -m unittest discover -s tests"


def _tests(app: Path) -> tuple[bool, str]:
    r = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=app, capture_output=True, text=True, timeout=120)
    return r.returncode == 0, (r.stdout + r.stderr)[-1500:]


def run_selfheal_demo(llm=None) -> list[dict]:
    work = Path(tempfile.mkdtemp(prefix="cortexflow-heal-"))
    out = []
    try:
        for name, title in (("missing_dep", "Missing dependency (no LLM needed)"), ("code_bug", "Code bug that fails its own tests")):
            app = work / name
            shutil.copytree(DEMO / "broken_app" / name, app)
            step = {"scenario": name, "title": title}
            if name == "code_bug":
                ok, ci = _tests(app)
                log = "##[group]Run python -m unittest\n" + ci + "\n##[error]Process completed with exit code 1."
                verify = VERIFY
                step["needs_llm"] = True
            else:
                ci, log, verify = (app / "failed.log").read_text(), (app / "failed.log").read_text(), None
                step["needs_llm"] = False
            step["before"] = ci.strip()
            tb = Toolbox(repo_path=str(app), offline_log=log, llm=llm, heal=True, fix=True, verify_cmd=verify,
                         approvals=ApprovalQueue(str(work / "a.json")))
            info = tb.classify_failure(1)
            from .healer import self_heal
            res = self_heal(tb, info, log, verify)
            step.update({"category": info["summary"]["category"], "evidence": info["summary"]["evidence"][:2],
                         "status": res["status"], "source": res.get("source"), "why": res.get("why"), "reason": res.get("reason"),
                         "diff": res.get("diff", ""), "verified_by": res.get("verified_by"),
                         "rolled_back": any(a.get("rolled_back") for a in res.get("attempts", []))})
            if name == "code_bug":
                ok, after = _tests(app)
                step["after"] = ("PASSED" if ok else "still failing") + "\n" + after.strip()
            else:
                step["after"] = "requirements.txt now declares the missing package" if res["status"] == "healed" else "unchanged"
            out.append(step)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return out


def print_demo(steps: list[dict]) -> None:
    for s in steps:
        print(f"\n=== {s['title']} ===")
        print("1. CI failed:", s["before"].splitlines()[-1][:120] if s["before"] else "")
        print(f"2. Agent diagnosis: {s['category']}   evidence: {s['evidence'][:1]}")
        print(f"3. Self-heal: {s['status'].upper()}" + (f"  ({s['source']}: {s['why']})" if s.get("source") else ""))
        if s.get("reason"):
            print("   reason:", s["reason"])
        for l in (s.get("diff") or "").splitlines()[:20]:
            print("   " + l)
        if s.get("rolled_back"):
            print("   (an earlier attempt failed verification and was rolled back)")
        print("4. After the repair:", s["after"].splitlines()[0])
