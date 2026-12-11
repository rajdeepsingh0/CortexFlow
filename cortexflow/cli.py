"""Command line: python -m cortexflow <command>"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from .agent import LLMAgent, RuleAgent, Toolbox, decide_and_execute
from .approvals import ApprovalQueue
from .bench import print_bench, run_bench
from .detectors import SEV, scan_text
from .evaluation import inject_failure, run_eval, to_markdown
from .llm import LLMClient, load_env_file

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo"


def _llm(args, quiet=False):
    if getattr(args, "no_ai", False):
        return None
    c = LLMClient()
    if not c.available:
        if not quiet:
            print("[ai] No ANTHROPIC_API_KEY - running with deterministic rules only. (Put the key in .env to enable the LLM.)")
        return None
    return c


def _gh():
    tok, repo = os.environ.get("GITHUB_TOKEN"), os.environ.get("GITHUB_REPOSITORY") or os.environ.get("TARGET_REPO")
    if tok and repo:
        from .github_api import GitHubClient
        return GitHubClient(tok, repo)
    return None


def _toolbox(args, llm, log=None, path=None):
    q = ApprovalQueue()
    return Toolbox(gh=_gh() if getattr(args, "apply", False) else None, repo_path=path or getattr(args, "path", "."),
                   dry_run=not getattr(args, "apply", False), offline_log=log, audit_file=getattr(args, "audit_file", None),
                   llm=llm, approvals=q, propose=getattr(args, "propose", False),
                   heal=getattr(args, "fix_preview", False) or getattr(args, "fix", False), fix=getattr(args, "fix", False),
                   verify_cmd=getattr(args, "verify", None))


def _usage(llm):
    if llm:
        print(f"[ai] LLM was called {llm.usage_line()}")


def _out(lines):
    print("\n".join(lines))


def cmd_llm_check(args):
    c = LLMClient()
    ok, msg = c.check()
    print(("[ok] " if ok else "[FAIL] ") + msg)
    return 0 if ok else 1


def cmd_demo(args):
    llm = _llm(args)
    banner = lambda t: print(f"\n=== {t} ===")
    banner("Demo 1: scan a repo with a Megalodon-style malicious workflow")
    tb = _toolbox(args, llm, path=str(DEMO / "sample_repo"))
    _out(RuleAgent(tb).handle_scan())
    for n, title in (("network", "Demo 2: flaky network failure -> safe auto-retry"),
                     ("tests", "Demo 3: real test failure -> issue with diagnosis, NOT retried"),
                     ("suspicious", "Demo 4: failing run whose log shows secret theft -> security alert, NOT retried")):
        banner(title)
        log = (DEMO / f"failed_run_{n}.log").read_text()
        tb = _toolbox(args, llm, log=log)
        _out(RuleAgent(tb).handle_failure(1000))
    banner("Demo 5: guardrails")
    tb = _toolbox(args, llm, path=str(DEMO / "sample_repo"))
    print("  disable cortexflow.yml ->", tb.disable_workflow(".github/workflows/cortexflow.yml")["status"], "(guard never disables itself)")
    banner("Demo 6: SELF-HEALING (real repairs, verified, rolled back if they fail)")
    from .healdemo import print_demo, run_selfheal_demo
    print_demo(run_selfheal_demo(llm))
    _usage(llm)
    print("\nDry-run: nothing was changed. Add --apply with GITHUB_TOKEN to act for real; human approval gates quarantine.")
    return 0


def cmd_scan(args):
    llm = _llm(args)
    tb = _toolbox(args, llm)
    rep = tb.scan_repository()
    _out(RuleAgent(tb).handle_scan() if args.heal else
         [f"Verdict: {rep['verdict'].upper()} ({rep['count']} findings, {rep['files_scanned']} files)"] +
         [f"  [{f['severity']}] {f['rule']} {f['file']}:{f['line']} {f['message']}" for f in rep["findings"][:20]])
    _usage(llm)
    gho = os.environ.get("GITHUB_OUTPUT")
    if gho:
        with open(gho, "a") as f:
            f.write(f"verdict={rep['verdict']}\ncount={rep['count']}\n")
    order = {"none": 0, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    return 1 if args.fail_on and order.get(rep["verdict"], 0) >= order[args.fail_on] else 0


def cmd_analyze(args):
    args.fix = args.fix or not args.suggest_only
    log = Path(args.logfile).read_text(errors="ignore")
    llm = _llm(args)
    tb = _toolbox(args, llm, log=log)
    _out(RuleAgent(tb).handle_failure(0))
    _usage(llm)
    return 0


def cmd_heal(args):
    args.fix = args.fix or not args.suggest_only
    llm = _llm(args)
    log = Path(args.log_file).read_text(errors="ignore") if args.log_file else None
    tb = _toolbox(args, llm, log=log)
    if args.llm and llm:
        print(LLMAgent(llm, tb).run(f"Handle failed run {args.run_id} in {args.repo or 'this repo'}."))
    else:
        _out(RuleAgent(tb).handle_failure(args.run_id))
    _usage(llm)
    return 0


def cmd_selfheal_demo(args):
    """End-to-end: broken app fails its tests -> agent diagnoses -> repairs the files -> tests re-run -> rollback if still red."""
    from .healdemo import print_demo, run_selfheal_demo
    llm = None if args.no_ai else _llm(args, quiet=True)
    if not llm:
        print("[ai] No LLM: only the scenario that needs no LLM can be repaired.")
    print_demo(run_selfheal_demo(llm))
    _usage(llm)
    return 0


def _responder(args, llm, gh):
    from .incidents import IncidentStore
    from .notify import Notifier
    from .responder import Responder
    tb = Toolbox(gh=gh, repo_path=args.path, dry_run=gh is None, llm=llm, approvals=ApprovalQueue(), propose=True,
                 heal=True, fix=getattr(args, "fix", False), verify_cmd=getattr(args, "verify", None), audit_file=getattr(args, "audit_file", None))
    return Responder(tb, IncidentStore(), Notifier())


def _print_incident(inc):
    from .incidents import to_markdown
    print(to_markdown(inc))


def cmd_respond(args):
    """What runs the moment a pipeline run fails (any time, any trigger): diagnose -> heal/contain -> report -> email."""
    llm = _llm(args)
    gh = _gh() if args.apply else None
    rs = _responder(args, llm, gh)
    inc = rs.handle_failed_run(args.run_id, args.trigger)
    _print_incident(inc)
    _usage(llm)
    return 0


def cmd_watch(args):
    """Poll GitHub for failed runs and respond to each one - run this on a server or in Docker."""
    import time
    gh = _gh()
    if gh is None:
        print("watch needs GITHUB_TOKEN and GITHUB_REPOSITORY in .env")
        return 2
    llm = _llm(args)
    rs = _responder(args, llm, gh)
    state = Path(os.environ.get("CORTEXFLOW_WATCH_STATE", "watch-state.json"))
    seen = set(json.loads(state.read_text())) if state.exists() else set()
    every = int(os.environ.get("CORTEXFLOW_WATCH_SECONDS") or 300)
    print(f"[watch] checking every {every}s. Responding to failed runs; emailing {rs.notifier.groups}")
    while True:
        try:
            for r in gh.list_failed_runs():
                if r["id"] not in seen:
                    seen.add(r["id"])
                    print(f"[watch] new failed run {r['id']} ({r.get('event')}): responding")
                    rs.handle_failed_run(r["id"], r.get("event", "unknown"))
                    state.write_text(json.dumps(sorted(seen)))
            for i in rs.follow_up():
                print("[watch] follow-up on", i)
        except Exception as e:  # keep watching through network blips
            print("[watch] error:", e)
        if args.once:
            return 0
        time.sleep(every)


def cmd_incidents(args):
    from .incidents import IncidentStore
    st = IncidentStore()
    if args.id:
        inc = st.get(args.id)
        if not inc:
            print("unknown incident")
            return 1
        _print_incident(inc)
        return 0
    for i in st.list():
        print(f"{i['id']}  [{i['severity']:<8}] {i['status']:<15} {i['title']}")
    return 0


def cmd_incident_demo(args):
    """Simulates failed runs: the agent heals or contains each one, writes the incident report and emails people."""
    from .incidents import IncidentStore
    from .notify import Notifier
    from .responder import Responder
    from .sim import SCENARIOS, SimGitHub
    llm = _llm(args)
    store, notifier, queue = IncidentStore(), Notifier(), ApprovalQueue()
    for sc in args.scenarios or list(SCENARIOS):
        print(f"\n########## SIMULATION: a pipeline run fails ({sc}) ##########")
        sim = SimGitHub(sc)
        tb = Toolbox(gh=sim, repo_path=str(DEMO / "sample_repo"), dry_run=False, llm=llm, approvals=queue, propose=True, heal=True)
        rs = Responder(tb, store, notifier, simulated=True)
        inc = rs.handle_failed_run(1001, "simulated run")
        rs.follow_up()
        _print_incident(store.get(inc["id"]))
        print(f"(simulated GitHub calls: {sim.calls})")
    print("\nEmails (saved to the outbox; sent only if SMTP is configured):")
    for m in notifier.history(10):
        print(f"  [{m['status']}] {'URGENT ' if m['urgent'] else ''}{m['subject']} -> {', '.join(m['to']) or 'no recipients'}")
    _usage(llm)
    return 0


def cmd_notify_test(args):
    from .notify import Notifier
    n = Notifier()
    r = n.send("CortexFlow test email", "If you can read this, incident emails will reach you.", ["owners", "security", "admin"], incident="TEST")
    print(f"{r['status']}: {r['detail']}  recipients: {', '.join(r['to']) or 'none'}")
    return 0 if r["status"] in ("sent", "saved-not-sent") else 1


def cmd_bench(args):
    res = run_bench(args.dir or str(DEMO / "cases"))
    print_bench(res)
    return 0 if res["passed"] == res["total"] else 1


def cmd_eval(args):
    cases = args.cases
    if cases and not Path(cases).is_dir():
        cases = int(cases)
    res = run_eval(args.seed, args.ai, lambda i, n: print(f"\r  evaluating {i}/{n}", end="", file=sys.stderr),
                   args.heldout_only, cases)
    print(file=sys.stderr)
    md = to_markdown(res)
    print(md)
    if res.get("usage"):
        print(f"[ai] LLM was called {res['usage']}")
    if args.out:
        o = Path(args.out)
        if o.suffix == "":  # a folder was given
            o.mkdir(parents=True, exist_ok=True)
            o = o / "eval-report.md"
        o.parent.mkdir(parents=True, exist_ok=True)
        o.write_text(md)
        o.with_suffix(".json").write_text(json.dumps(res, indent=1))
        print(f"report written to {o}")
    return 0


def cmd_inject(args):
    from .evaluation import injected_log
    kind = args.category or args.kind
    if not kind:
        print("give a failure type, e.g. disk_full", file=sys.stderr)
        return 2
    if args.out:
        print("wrote", inject_failure(kind, args.out), file=sys.stderr)
    else:
        print(injected_log(kind, args.seed))
    return 0


def cmd_approvals(args):
    q = ApprovalQueue()
    if args.action in (None, "list"):
        items = q.list()
        for i in items:
            print(f"  {i['id']}  [{i['status']}]  {i['tool']} {i['args']}  - {i.get('reason', '')[:80]}")
        print(f"{len(items)} item(s).")
        return 0
    r = decide_and_execute(q, args.id, args.action == "approve", args.by, _gh() if args.apply else None)
    print(f"{r['id']}: {r['status']} -> {r['result']['status']}")
    return 0


def cmd_serve(args):
    from .web import serve
    serve(args.host, args.port)
    return 0


def main(argv=None):
    load_env_file(".env")
    p = argparse.ArgumentParser(prog="cortexflow", description="Agentic CI/CD guard")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--apply", action="store_true", help="really act (default: dry-run)")
        sp.add_argument("--no-ai", action="store_true", help="never call the LLM")
        sp.add_argument("--propose", action="store_true", help="queue high-impact actions for human approval")
        sp.add_argument("--audit-file")
        sp.add_argument("--path", default=".")
        sp.add_argument("--suggest-only", action="store_true", help="diagnose and advise only; do not repair")
        sp.add_argument("--fix", action="store_true", help="SELF-HEAL: write the repair into --path (LLM patches need --verify)")
        sp.add_argument("--fix-preview", action="store_true", help="show the repair as a diff without writing it")
        sp.add_argument("--verify", help="command that proves the repair works, e.g. 'python -m unittest'; failed repairs are rolled back")
    s = sub.add_parser("serve"); s.add_argument("--host", default="0.0.0.0"); s.add_argument("--port", type=int, default=8080); s.set_defaults(f=cmd_serve)
    s = sub.add_parser("demo"); common(s); s.set_defaults(f=cmd_demo)
    s = sub.add_parser("selfheal-demo"); s.add_argument("--no-ai", action="store_true"); s.set_defaults(f=cmd_selfheal_demo)
    s = sub.add_parser("respond"); common(s); s.add_argument("--run-id", type=int, required=True); s.add_argument("--trigger", default="schedule"); s.set_defaults(f=cmd_respond)
    s = sub.add_parser("watch"); common(s); s.add_argument("--once", action="store_true"); s.set_defaults(f=cmd_watch)
    s = sub.add_parser("incidents"); s.add_argument("id", nargs="?"); s.set_defaults(f=cmd_incidents)
    s = sub.add_parser("incident-demo"); common(s); s.add_argument("scenarios", nargs="*"); s.set_defaults(f=cmd_incident_demo)
    s = sub.add_parser("notify-test"); s.set_defaults(f=cmd_notify_test)
    s = sub.add_parser("llm-check"); s.set_defaults(f=cmd_llm_check)
    s = sub.add_parser("bench"); s.add_argument("--dir"); s.set_defaults(f=cmd_bench)
    s = sub.add_parser("eval"); s.add_argument("--ai", action="store_true"); s.add_argument("--heldout-only", action="store_true")
    s.add_argument("--cases", help="a number (limit) or a folder of labelled logs"); s.add_argument("--seed", type=int, default=0); s.add_argument("--out"); s.set_defaults(f=cmd_eval)
    s = sub.add_parser("inject"); s.add_argument("kind", nargs="?"); s.add_argument("--category"); s.add_argument("--seed", type=int, default=0)
    s.add_argument("--out"); s.set_defaults(f=cmd_inject)
    s = sub.add_parser("analyze"); common(s); s.add_argument("logfile"); s.set_defaults(f=cmd_analyze)
    s = sub.add_parser("approvals"); s.add_argument("action", nargs="?", choices=["list", "approve", "reject"])
    s.add_argument("id", nargs="?"); s.add_argument("--by", default="cli-user"); s.add_argument("--apply", action="store_true"); s.set_defaults(f=cmd_approvals)
    s = sub.add_parser("scan"); common(s); s.add_argument("--heal", action="store_true"); s.add_argument("--fail-on", choices=["medium", "high", "critical"]); s.set_defaults(f=cmd_scan)
    s = sub.add_parser("heal"); common(s); s.add_argument("--run-id", type=int, default=0); s.add_argument("--repo"); s.add_argument("--log-file")
    s.add_argument("--llm", action="store_true", help="let the LLM choose the tools (autonomous mode)"); s.set_defaults(f=cmd_heal)
    a = p.parse_args(argv)
    return a.f(a)
