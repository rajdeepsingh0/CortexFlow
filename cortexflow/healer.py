"""Self-healing: turn a diagnosis into a verified repair.

Two sources of repairs
  * playbooks - deterministic, no LLM (add a missing, really-imported dependency; add a job timeout)
  * LLM patch - the model proposes a minimal edit for failures no playbook knows

Guardrails (in code): every edit is validated (inside the repo, exact single match, no secrets/permissions/guard files,
no new network-and-shell patterns); LLM patches are applied locally ONLY when a verify command proves they work, and are
rolled back automatically otherwise; on GitHub the repair goes into a pull request, never straight onto the default branch.
"""
from __future__ import annotations

import difflib
import os
import re
import shlex
import subprocess
from pathlib import Path

from .detectors import SEV, scan_text
from .llm import LLMError, propose_patch
from .redact import redact

BLOCKED_NAMES = {"cortexflow.yml", "cortexflow.yaml", ".env", ".env.example"}
SOURCE_EXT = (".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".go", ".rs", ".rb", ".cs", ".yml", ".yaml", ".json", ".toml", ".txt", ".cfg", ".sh")
PIP_NAMES = {"yaml": "PyYAML", "PIL": "Pillow", "cv2": "opencv-python", "sklearn": "scikit-learn", "bs4": "beautifulsoup4",
             "dateutil": "python-dateutil", "dotenv": "python-dotenv", "jwt": "PyJWT"}
STDLIB = set(getattr(__import__("sys"), "stdlib_module_names", ()))


# ---------------------------------------------------------------- edits
def _inside(repo: Path, rel: str) -> Path | None:
    p = (repo / rel).resolve()
    try:
        p.relative_to(repo.resolve())
    except ValueError:
        return None
    return p


def validate_edits(repo_path: str, edits: list[dict]) -> list[str]:
    """Returns a list of problems; empty = safe to apply."""
    repo, bad = Path(repo_path), []
    if not edits:
        return ["no edits proposed"]
    if len(edits) > 3:
        bad.append("more than 3 edits")
    for e in edits:
        rel = e.get("path", "")
        p = _inside(repo, rel)
        if p is None or not p.is_file():
            bad.append(f"{rel}: not an existing file inside the repository")
            continue
        if p.name.lower() in BLOCKED_NAMES or ".git/" in rel.replace("\\", "/") + "/" or p.suffix not in SOURCE_EXT + ("",):
            bad.append(f"{rel}: this file is protected")
            continue
        text = p.read_text(errors="ignore")
        if not e.get("find") or text.count(e["find"]) != 1:
            bad.append(f"{rel}: 'find' text must occur exactly once (found {text.count(e.get('find') or 'x')})")
            continue
        if len(e["replace"]) > 4000:
            bad.append(f"{rel}: replacement too large")
        new = e["replace"]
        if re.search(r"secrets\.|permissions:\s*write|write-all|toJSON\(", new) and not re.search(r"secrets\.|permissions:|toJSON\(", e["find"]):
            bad.append(f"{rel}: adds secret or permission changes (needs a human)")
        if any(SEV[f.severity] >= 3 for f in scan_text(new, rel)):
            bad.append(f"{rel}: replacement looks like a security risk")
        if redact(new) != new:
            bad.append(f"{rel}: replacement contains a secret")
    return bad


def render_diff(repo_path: str, edits: list[dict]) -> str:
    out = []
    for e in edits:
        p = _inside(Path(repo_path), e["path"])
        old = p.read_text(errors="ignore")
        new = old.replace(e["find"], e["replace"], 1)
        out += list(difflib.unified_diff(old.splitlines(), new.splitlines(), f"a/{e['path']}", f"b/{e['path']}", lineterm="", n=2))
    return "\n".join(out)


def apply_edits(repo_path: str, edits: list[dict]) -> dict[str, str]:
    """Writes the edits and returns the ORIGINAL contents so they can be rolled back."""
    backup = {}
    for e in edits:
        p = _inside(Path(repo_path), e["path"])
        old = p.read_text(errors="ignore")
        backup.setdefault(e["path"], old)
        p.write_text(old.replace(e["find"], e["replace"], 1))
    return backup


def rollback(repo_path: str, backup: dict[str, str]) -> None:
    for rel, text in backup.items():
        _inside(Path(repo_path), rel).write_text(text)


def run_verify(repo_path: str, cmd: str, timeout: int = 180, log: str = "") -> tuple[bool, str]:
    """Run the proof command. The failed log is given in CORTEXFLOW_FAILED_LOG so a script can check only what broke."""
    try:
        env = {**os.environ, "CORTEXFLOW_FAILED_LOG": log[-4000:]}
        r = subprocess.run(shlex.split(cmd), cwd=repo_path, capture_output=True, text=True, timeout=timeout, env=env)
        return r.returncode == 0, (r.stdout + "\n" + r.stderr)[-6000:]
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, f"verify command failed to run: {e}"


# ---------------------------------------------------------------- playbooks (no LLM needed)
def _py_imports(repo: Path) -> set[str]:
    names = set()
    for f in list(repo.rglob("*.py"))[:300]:
        if any(part in (".git", "venv", ".venv", "node_modules") for part in f.parts):
            continue
        for m in re.finditer(r"^\s*(?:import|from)\s+([A-Za-z_][\w]*)", f.read_text(errors="ignore"), re.M):
            names.add(m.group(1))
    return names


def _requirements_file(repo: Path, log: str, mod: str) -> Path | None:
    """The requirements file that belongs to the failing code: one named in the log, then the root one, then the one
    next to the code that imports the missing module, then the only one in the repo."""
    skip = ("node_modules", ".git", "venv", ".venv")
    cands = [c for c in repo.rglob("requirements*.txt") if not any(p in skip for p in c.parts)][:20]
    for c in cands:
        rel = str(c.relative_to(repo)).replace("\\", "/")
        if rel in log:
            return c
    if (repo / "requirements.txt").is_file():
        return repo / "requirements.txt"
    for f in list(repo.rglob("*.py"))[:300]:
        if mod and re.search(rf"^\s*(?:import|from)\s+{re.escape(mod)}\b", f.read_text(errors="ignore"), re.M):
            near = [c for c in cands if c.parent in f.parents or c.parent == f.parent]
            if near:
                return near[0]
    return cands[0] if len(cands) == 1 else None


def playbook_edits(category: str, log: str, repo_path: str) -> tuple[list[dict], str]:
    repo = Path(repo_path)
    if category == "dependency_error":
        m = re.search(r"No module named '([A-Za-z_][\w]*)", log)
        req = _requirements_file(repo, log, m.group(1) if m else "")
        if m and req is not None:
            mod = m.group(1)
            pkg = PIP_NAMES.get(mod, mod)
            # supply-chain guard: never add a package just because a log mentions it - the repo must really import it
            if mod in _py_imports(repo) and mod not in STDLIB and not re.search(rf"^{re.escape(pkg)}\b", req.read_text(), re.I | re.M):
                text = req.read_text()
                last = text.rstrip("\n").split("\n")[-1] if text.strip() else ""
                if last:
                    return [{"path": str(req.relative_to(repo)), "find": last, "replace": f"{last}\n{pkg}"}], f"add '{pkg}' (imported by the code, missing from requirements.txt)"
    if category == "timeout":
        wf = repo / ".github" / "workflows"
        for f in sorted(wf.glob("*.y*ml")) if wf.exists() else []:
            if f.name.lower() in BLOCKED_NAMES:
                continue
            t = f.read_text(errors="ignore")
            m = re.search(r"^(\s+)runs-on:.*$", t, re.M)
            if m and "timeout-minutes" not in t and t.count(m.group(0)) == 1:
                return [{"path": str(f.relative_to(repo)), "find": m.group(0),
                         "replace": f"{m.group(0)}\n{m.group(1)}timeout-minutes: 30"}], "bound the job with timeout-minutes: 30 so a hang fails fast"
    return [], ""


def _relevant_files(repo: Path, log: str, limit: int = 4) -> dict[str, str]:
    found = {}
    for m in re.finditer(r"([\w./\\-]+\.(?:py|js|ts|tsx|jsx|java|go|rs|rb|cs|json|toml|ya?ml|txt|cfg|sh))", log):
        rel = m.group(1).replace("\\", "/").lstrip("./")
        for cand in (repo / rel, *list(repo.rglob(Path(rel).name))[:3]):
            try:
                c = cand.resolve()
                c.relative_to(repo.resolve())
            except ValueError:
                continue
            if c.is_file() and c.name.lower() not in BLOCKED_NAMES and c.stat().st_size < 30000:
                found.setdefault(str(c.relative_to(repo.resolve())), c.read_text(errors="ignore"))
        if len(found) >= limit:
            break
    # a traceback usually names only the TEST file; the code under test is imported, so pull in what the tests import
    for name, body in list(found.items()):
        for m in re.finditer(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))", body, re.M):
            mod = (m.group(1) or m.group(2)).split(".")[0]
            for cand in list(repo.rglob(mod + ".py"))[:2]:
                try:
                    c = cand.resolve()
                    c.relative_to(repo.resolve())
                except ValueError:
                    continue
                if c.is_file() and c.name.lower() not in BLOCKED_NAMES and c.stat().st_size < 30000 and len(found) < limit + 2:
                    found.setdefault(str(c.relative_to(repo.resolve())), c.read_text(errors="ignore"))
    return found


# ---------------------------------------------------------------- the healing loop
def self_heal(tb, info: dict, log: str, verify_cmd: str | None = None, rounds: int = 2) -> dict:
    """Plan -> validate -> (apply -> verify -> rollback) or open a PR. Returns a result dict with a plain status."""
    s = info["summary"]
    if info["security_suspected"]:
        return {"status": "refused", "reason": "security concern: a human must handle this, no automatic repair"}
    if info["transient"]:
        return {"status": "not-needed", "reason": "transient failure: re-running is the repair"}
    repo = Path(tb.repo_path)
    attempts = []
    cur_log = log
    for rnd in range(1, rounds + 1):
        edits, why = playbook_edits(s["category"], cur_log, tb.repo_path)
        source = "playbook"
        if not edits and tb.llm:
            files = _relevant_files(repo, cur_log)
            if not files:
                return {"status": "no-fix", "reason": "no repository file named in the log, nothing to repair", "attempts": attempts}
            try:
                p = propose_patch(tb.llm, s, cur_log, files)
            except LLMError as e:
                return {"status": "no-fix", "reason": f"LLM unavailable: {e}", "attempts": attempts}
            edits, why, source = p["edits"], p["explanation"], "llm"
            if p["confidence"] < 0.6:
                return {"status": "no-fix", "reason": f"LLM not confident enough ({p['confidence']:.0%}): {why}", "attempts": attempts}
        if not edits:
            return {"status": "no-fix", "reason": "no safe automatic repair known for this failure", "attempts": attempts}
        problems = validate_edits(tb.repo_path, edits)
        if problems:
            return {"status": "refused", "reason": "; ".join(problems[:3]), "attempts": attempts}
        diff = render_diff(tb.repo_path, edits)
        res = {"source": source, "why": why, "diff": diff, "files": sorted({e["path"] for e in edits}), "round": rnd}
        attempts.append(res)
        if tb.gh is not None and not tb.dry_run and not getattr(tb.gh, "is_sim", False):  # GitHub: the repair goes into a pull request
            return {**res, "status": "pull-request", "pr": tb.open_fix_pr(edits, s, why, diff)}
        if not tb.fix:  # nothing is written without --fix
            return {**res, "status": "dry-run", "attempts": attempts}
        if source == "llm" and not verify_cmd:
            return {**res, "status": "diff-only", "reason": "LLM patches are applied only when --verify proves they work", "attempts": attempts}
        backup = apply_edits(tb.repo_path, edits)
        if verify_cmd:
            ok, out = run_verify(tb.repo_path, verify_cmd, log=cur_log)
        else:  # playbook edits are self-evident: re-read the files
            ok, out = all(e["replace"] in _inside(repo, e["path"]).read_text() for e in edits), ""
        tb._log("self_heal", {"round": rnd, "source": source, "files": res["files"]}, {"verified": ok})
        if ok:
            return {**res, "status": "healed", "verified_by": verify_cmd or "re-read of the edited files", "attempts": attempts}
        rollback(tb.repo_path, backup)
        res["rolled_back"] = True
        cur_log = out  # learn from the failed attempt
        s = {**s, "root_cause": "previous automatic fix did not pass verification"}
    return {"status": "rolled-back", "reason": "no verified repair after the allowed attempts; every change was undone", "attempts": attempts}
