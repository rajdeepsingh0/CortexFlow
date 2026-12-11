"""Safe auto-fixes for a workflow file that is NOT malicious but is weak: no job timeout, no least-privilege permissions."""
from __future__ import annotations

import difflib
import re

from .detectors import SEV, scan_text


def harden_workflow(text: str) -> tuple[str, list[str]]:
    """Returns (new_text, human-readable list of changes). Never touches attacks: callers must block those instead."""
    lines, changes = text.split("\n"), []
    if not re.search(r"^permissions:", text, re.M) and re.search(r"^jobs:\s*$", text, re.M):
        i = next(n for n, l in enumerate(lines) if re.match(r"^jobs:\s*$", l))
        lines[i:i] = ["permissions:", "  contents: read", ""]
        changes.append("added top-level `permissions: contents: read` (least privilege)")
    out, i = [], 0
    jobs_at = next((n for n, l in enumerate(lines) if re.match(r"^jobs:\s*$", l)), None)
    while i < len(lines):
        l = lines[i]
        m = re.match(r"^(\s+)runs-on:", l)
        if jobs_at is not None and i > jobs_at and m:
            indent = m.group(1)
            # job block = from here to the next job key (indent - 2) or end
            j = i + 1
            while j < len(lines) and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) >= len(indent)):
                j += 1
            k = i - 1
            while k > jobs_at and (not lines[k].strip() or len(lines[k]) - len(lines[k].lstrip()) >= len(indent)):
                k -= 1
            block = "\n".join(lines[k:j])
            out.append(l)
            if "timeout-minutes" not in block:
                out.append(f"{indent}timeout-minutes: 30")
                changes.append(f"added `timeout-minutes: 30` to job `{lines[k].strip().rstrip(':')}`")
        else:
            out.append(l)
        i += 1
    new = "\n".join(out)
    if any(SEV[f.severity] >= 3 for f in scan_text(new, "fixed.yml")):
        return text, []   # never output a "fixed" file that still looks dangerous
    return new, changes


def diff(old: str, new: str) -> str:
    return "\n".join(difflib.unified_diff(old.splitlines(), new.splitlines(), "workflow.yml", "workflow.fixed.yml", lineterm="", n=2))
