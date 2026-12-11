"""Runs the labelled cases in demo/cases. File name prefix = expected result:
logs: <category>__x.log | security__x.log | clean__x.log      workflows: malicious__x.yml | benign__x.yml
Drop your own files in the folders and run again."""
from __future__ import annotations

from pathlib import Path

from .detectors import SEV, scan_text
from .failures import classify


def _flag(t):
    return any(SEV[f.severity] >= 3 for f in scan_text(t, "case"))


def run_bench(root: str = "demo/cases") -> dict:
    rows = []
    base = Path(root)
    for f in sorted((base / "logs").glob("*")) if (base / "logs").exists() else []:
        exp, text = f.name.split("__")[0], f.read_text(errors="ignore")
        got = "security" if _flag(text) else classify(text).category
        if exp == "clean":
            ok = got in ("unknown", "test_failure") and not _flag(text) or got == "unknown"
            got = "clean" if ok else got
        rows.append({"file": f.name, "expected": exp, "got": got, "ok": got == exp or (exp == "clean" and ok)})
    for f in sorted((base / "workflows").glob("*")) if (base / "workflows").exists() else []:
        exp = f.name.split("__")[0]
        got = "malicious" if _flag(f.read_text(errors="ignore")) else "benign"
        rows.append({"file": f.name, "expected": exp, "got": got, "ok": got == exp})
    n = len(rows)
    ok = sum(r["ok"] for r in rows)
    return {"total": n, "passed": ok, "accuracy": round(ok / n, 3) if n else 0.0, "rows": rows}


def print_bench(res: dict) -> None:
    for r in res["rows"]:
        print(f"  {'PASS' if r['ok'] else 'FAIL'}  {r['file']:<48} expected={r['expected']:<18} got={r['got']}")
    print(f"\nBench: {res['passed']}/{res['total']} = {res['accuracy']:.1%}")
