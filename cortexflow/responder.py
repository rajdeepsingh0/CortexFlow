"""Incident response policy: what the agent does ALONE, what the Admin decides, and what only a person can do.
Works the same at any time of day, whatever triggered the run (push, pull request, schedule, manual).

  Agent alone      : re-run transient failures, apply verified repairs, harden weak workflows, BLOCK the pipeline the moment an
                     attack or a leaked secret is seen (cancel the run + disable the workflow), open the issue, write the
                     incident report, email the right people.
  Admin approval   : only for CRITICAL CHANGES to secrets / passwords: e.g. deleting an exposed GitHub secret. Blocking is
                     NOT gated (it is reversible); the Admin may release a block that was a false alarm.
  Human only       : creating NEW secret values at the provider (cloud keys, tokens): the agent never sees or makes them.
"""
from __future__ import annotations

import re

from .agent import Toolbox
from .approvals import ApprovalQueue
from .healer import self_heal
from .incidents import STATUSES, IncidentStore
from .notify import Notifier

SECRET_NAME = re.compile(r"secrets\.([A-Za-z_][A-Za-z0-9_]*)")


class Responder:
    def __init__(self, tb: Toolbox, store: IncidentStore | None = None, notifier: Notifier | None = None, simulated: bool = False):
        self.tb, self.store, self.notifier, self.simulated = tb, store or IncidentStore(), notifier or Notifier(), simulated

    # ---- email: one on creation, one on every important change
    def _mail(self, inc: dict, headline: str, groups: list[str], urgent: bool = False) -> None:
        body = (f"{headline}\n\nIncident: {inc['id']}   Severity: {inc['severity']}   Status: {inc['status']}\n"
                f"Run: {inc['run_id']}   Trigger: {inc['trigger']}" + ("   (SIMULATION)" if inc.get("simulated") else "") +
                f"\n\nWhat happened:\n{inc['root_cause']}\n\nWhat the agent did:\n" +
                "\n".join(f"- {e['actor']}: {e['action']}" for e in inc["timeline"]) +
                ("\n\nA PERSON MUST:\n" + "\n".join(f"- {a}" for a in inc["human_actions"]) if inc["human_actions"] else "") +
                "\n\nFull report: incidents/" + inc["id"] + ".md (also in the dashboard)\n")
        rec = self.notifier.send(f"{inc['id']}: {inc['title']}", body, groups, urgent, inc["id"])
        self.store.update(inc["id"], "agent", f"emailed {', '.join(groups)}", f"{rec['status']}: {', '.join(rec['to']) or rec['detail']}")

    # ---- main entry: a pipeline run failed (scheduled, push, PR ...)
    def handle_failed_run(self, run_id: int, trigger: str = "manual") -> dict:
        tb, st = self.tb, self.store
        info = tb.classify_failure(run_id)
        s = info["summary"]
        log = tb.offline_log if tb.offline_log is not None else tb.gh.get_run_log(run_id)
        run = tb.gh.get_run(run_id) if tb.gh is not None and tb.offline_log is None else {}
        wf = run.get("path", "")
        trig = f"{run.get('event', trigger)} ({run.get('name', 'pipeline')})" if run else trigger
        sev = "critical" if info["security_suspected"] else ("low" if info["transient"] else "medium")
        kind = "security" if info["security_suspected"] else "failure"
        inc = st.create(f"{s['category']} in run {run_id}", sev, kind, trig, run_id, s["category"], s["root_cause"], s["evidence"], self.simulated)
        st.update(inc["id"], "agent", "detected the failed run and diagnosed it",
                  f"{s['category']} ({s['confidence']:.0%}, {s['source']}); step '{s['step'] or '?'}', log line {s['line_no']}")

        if info["security_suspected"]:
            self._attack(inc, info, log, run_id, wf)
        elif info["transient"]:
            r = tb.rerun_failed_jobs(run_id)
            ok = r["status"] in ("done", "dry-run")
            st.update(inc["id"], "agent", "re-ran only the failed jobs" if ok else "wanted to re-run but the guardrail refused",
                      r.get("reason") or r["status"],
                      status="auto-healing" if r["status"] == "done" else "needs-human",
                      followup={"rerun": run_id} if r["status"] == "done" else {})
            if r["status"] != "done":
                st.update(inc["id"], human_actions=["Re-run the failed jobs manually if the failure persists"])
        else:
            self._failure(inc, info, log, run_id)
        inc = st.get(inc["id"])
        self._mail(inc, f"CortexFlow handled a {inc['severity']} incident.", ["owners"] + (["security", "admin"] if kind == "security" else []),
                   urgent=kind == "security")
        return st.get(inc["id"])

    def _failure(self, inc, info, log, run_id):
        tb, st = self.tb, self.store
        s = info["summary"]
        res = self_heal(tb, info, log, tb.verify_cmd) if tb.heal else {"status": "no-fix", "reason": "repair not enabled"}
        if res["status"] == "healed":
            st.update(inc["id"], "agent", f"repaired the problem ({res.get('source')}): {res.get('why', '')}", ", ".join(res.get("files", [])),
                      status="auto-resolved", fix=f"{res.get('why', '')}. Verified by: {res.get('verified_by')}.\n\n```diff\n{res.get('diff', '')[:1500]}\n```")
        elif res["status"] == "pull-request":
            st.update(inc["id"], "agent", "opened a pull request with the repair", res["pr"].get("status", ""), status="fix-proposed",
                      fix=res.get("why", ""), human_actions=["Review and merge the pull request"])
        else:
            iss = tb.open_issue(f"[CortexFlow] {inc['id']}: {s['category']} in run {run_id}",
                                f"{s['root_cause']}\n\nFix steps:\n" + "\n".join(f"- {x}" for x in s["fix_steps"]))
            st.update(inc["id"], "agent", f"no safe automatic repair ({res.get('reason', res['status'])}); opened an issue", iss["status"],
                      status="needs-human", human_actions=s["fix_steps"][:4])

    def _blocked_note(self, long: bool) -> str:
        if getattr(self.tb.gh, "is_sim", False):
            return "BLOCKED (simulated: the built-in stand-in disabled it; set GITHUB_TOKEN to block on your real repository)"
        return "BLOCKED on GitHub: the workflow is disabled" + (" and cannot run" if long else "")

    def _secret_names(self, base: set, all_exposed: bool = False) -> list[str]:
        names = set(base)
        if all_exposed and self.tb.gh is not None and not self.tb.dry_run:
            try:
                names |= set(self.tb.gh.list_secret_names())
            except Exception:
                pass
        return sorted(names)[:8]

    def _request_revocations(self, inc_id: str, names: list[str]) -> int:
        """Changing secrets is a critical change: each one waits for the Admin."""
        if not self.tb.approvals:
            return 0
        for n in names:
            self.tb.approvals.add("revoke_secret", {"name": n, "incident": inc_id},
                                  "Delete this exposed secret from GitHub; a NEW value must then be created at the provider")
        if names:
            self.store.update(inc_id, "agent", f"asked the Admin to approve revoking {len(names)} exposed secret(s)", ", ".join(names))
        return len(names)

    def _attack(self, inc, info, log, run_id, wf):
        tb, st = self.tb, self.store
        c = tb.cancel_run(run_id)
        st.update(inc["id"], "agent", "cancelled the run to stop further damage", c["status"])
        br = tb.scan_repository().get("blast_radius", {})
        base = set(SECRET_NAME.findall(log))
        for f in br.values():
            base |= set(f["secrets"])
        names = self._secret_names(base, any(f["all_secrets_exposed"] for f in br.values()))
        target = wf or next(iter(br), "")
        human = []
        if target:  # BLOCK the pipeline right away: no approval needed, and the Admin can release it
            b = tb.block_workflow(target, "; ".join(info["security_reasons"][:2]))
            enforced = b["status"] == "done"
            st.update(inc["id"], "agent", self._blocked_note(True) if enforced else
                      f"block decided for {target} but NOT enforced: {b.get('reason') or b.get('error') or 'no GitHub connection (dry-run)'}", b["status"],
                      block={"file": target, "enforced": enforced})
        else:
            st.update(inc["id"], "agent", "could not tell which workflow ran, so nothing was blocked", "")
            human.append("Disable the suspicious workflow manually")
        n = self._request_revocations(inc["id"], names)
        human += (["Admin: approve revoking the exposed secrets (dashboard)"] if n else []) + \
                 [("After revoking, create NEW values for: " + ", ".join(names) + " at the provider (cloud, npm, ...)") if names else "Rotate ALL secrets this workflow can reach",
                  "Review and revert the commits that touched the workflow"]
        iss = tb.open_issue(f"[CortexFlow] {inc['id']}: possible attack in run {run_id}",
                            "\n".join(f"- {r}" for r in info["security_reasons"]) + "\n\n" + "\n".join(f"- [ ] {h}" for h in human))
        st.update(inc["id"], "agent", "opened a security issue", iss["status"])
        st.update(inc["id"], "agent", "never handles secret values: new secrets are created by people", status="awaiting-admin" if n else "needs-human",
                  human_actions=human, fix="Contained: run cancelled and pipeline blocked. Exposed secrets need the Admin's approval to revoke, and new values from a person.")

    # ---- a workflow file was scanned (dashboard, pull request, upload)
    def handle_workflow(self, text: str, name: str = "uploaded.yml", trigger: str = "manual scan", use_llm_review: bool = False) -> dict:
        from .detectors import SEV, blast_radius, scan_text
        from .harden import diff, harden_workflow
        tb, st = self.tb, self.store
        fs = [f for f in scan_text(text, name)]
        verdict = max((f.severity for f in fs), key=lambda v: SEV[v], default="info")
        ai = None
        if tb.llm:
            from .llm import LLMError, review_workflow
            try:
                ai = review_workflow(tb.llm, text)
                if ai["verdict"] == "malicious" and SEV[verdict] < 3:
                    verdict = "high"
            except LLMError as e:
                ai = {"error": str(e)}
        out = {"verdict": verdict, "findings": [f.to_dict() for f in fs][:20], "ai": ai, "blast_radius": blast_radius(text), "incident": None,
               "decision": "allowed", "fixed_text": None, "diff": "", "changes": []}
        if SEV[verdict] >= 3:
            reasons = [f.message for f in fs if SEV[f.severity] >= 3] or (ai or {}).get("reasons", [])
            inc = st.create(f"malicious workflow {name}", "critical", "security", trigger, 0, "security_threat",
                            "The workflow contains attack behaviour: " + "; ".join(dict.fromkeys(reasons))[:400],
                            [f.evidence for f in fs if SEV[f.severity] >= 3 and f.evidence][:3], self.simulated)
            st.update(inc["id"], "agent", f"scanned {name}: {verdict.upper()} ({len(fs)} findings)")
            b = tb.block_workflow(name, "; ".join(reasons[:2]))
            enforced = b["status"] == "done"
            st.update(inc["id"], "agent", self._blocked_note(False) if enforced else
                      "block decided: this pipeline must not run" + ("" if b["status"] == "done" else f" (NOT enforced: {b.get('reason') or b.get('error') or 'no GitHub connection configured'})"),
                      b["status"], block={"file": name, "enforced": enforced})
            names = self._secret_names(set(out["blast_radius"]["secrets"]), out["blast_radius"]["all_secrets_exposed"])
            n = self._request_revocations(inc["id"], names)
            human = (["Admin: approve revoking the exposed secrets (dashboard)"] if n else []) + \
                    [("After revoking, create NEW values for: " + ", ".join(names) + " at the provider") if names else "Rotate ALL secrets this workflow can reach",
                     "Review and revert the commits that added this workflow"]
            iss = tb.open_issue(f"[CortexFlow] {inc['id']}: malicious workflow {name}", "\n".join(f"- [ ] {h}" for h in human))
            st.update(inc["id"], "agent", "opened a security issue", iss["status"])
            st.update(inc["id"], "agent", "never handles secret values: new secrets are created by people", status="awaiting-admin" if n else "needs-human",
                      human_actions=human, fix="Contained: pipeline blocked. Exposed secrets need the Admin's approval to revoke, and new values from a person.")
            out.update(decision="blocked", incident=st.get(inc["id"]))
            self._mail(st.get(inc["id"]), "A malicious workflow was blocked.", ["owners", "security", "admin"], urgent=True)
        elif SEV[verdict] == 2:
            msgs = [f.message for f in fs if f.severity == "medium"]
            inc = st.create(f"risky pattern in workflow {name}", "medium", "hardening", trigger, 0, "workflow_weakness",
                            "Not an attack, but risky: " + "; ".join(dict.fromkeys(msgs))[:400], [f.evidence for f in fs if f.evidence][:2], self.simulated)
            st.update(inc["id"], "agent", f"scanned {name}: {len(fs)} risky pattern(s); not blocked because nothing malicious was found",
                      status="needs-human", human_actions=["Review the flagged lines and replace the risky pattern"])
            out.update(decision="review", incident=st.get(inc["id"]))
            self._mail(st.get(inc["id"]), "A risky pattern needs a human review.", ["owners"])
        else:
            new, changes = harden_workflow(text)
            if changes:
                d = diff(text, new)
                inc = st.create(f"workflow {name} hardened", "low", "hardening", trigger, 0, "workflow_weakness",
                                "The workflow is not malicious but was weak: " + "; ".join(changes), [], self.simulated)
                st.update(inc["id"], "agent", f"scanned {name}: no attack found, {len(changes)} weakness(es)")
                st.update(inc["id"], "agent", "prepared the hardened workflow", "; ".join(changes), status="auto-resolved",
                          fix="Changes:\n- " + "\n- ".join(changes) + f"\n\n```diff\n{d[:1500]}\n```")
                out.update(decision="hardened", incident=st.get(inc["id"]), fixed_text=new, diff=d, changes=changes)
                self._mail(st.get(inc["id"]), "A weak workflow was hardened automatically.", ["owners"])
        return out

    # ---- later: did the re-run work? (called by the watcher, or right away in the simulation)
    def follow_up(self) -> list[str]:
        out = []
        for inc in self.store.list():
            run = inc.get("followup", {}).get("rerun")
            if not run or inc["status"] != "auto-healing":
                continue
            r = self.tb.gh.get_run(run)
            if r.get("status") != "completed":
                continue
            if r.get("conclusion") == "success":
                self.store.update(inc["id"], "agent", "confirmed: the re-run PASSED", f"attempt {r.get('run_attempt')}", status="auto-resolved",
                                  fix="The failure was transient (for example a registry timeout). Re-running only the failed jobs fixed it.")
                self._mail(self.store.get(inc["id"]), "Resolved by the agent. No action needed.", ["owners"])
            else:
                self.store.update(inc["id"], "agent", "the re-run failed again: escalating", r.get("conclusion", ""), status="needs-human",
                                  human_actions=["The retry did not help: investigate manually"])
                self._mail(self.store.get(inc["id"]), "The automatic retry failed. A person is needed.", ["owners"], urgent=True)
            out.append(inc["id"])
        return out


def admin_decision(store: IncidentStore, notifier: Notifier, queue: ApprovalQueue, item_id: str, approve: bool, by: str, tb: Toolbox | None) -> dict:
    """The Admin button: approve or reject a CRITICAL change (revoking an exposed secret)."""
    item = queue.decide(item_id, approve, by)
    a = item["args"]
    if not approve:
        res = {"status": "rejected"}
    elif tb is None or tb.gh is None:
        res = {"status": "approved-not-executed", "reason": "no GitHub connection configured (needs GITHUB_TOKEN with secrets permission)"}
    else:
        res = tb.apply_approved(item)
    queue.record_result(item_id, res)
    iid = a.get("incident")
    if iid and store.get(iid):
        verb = f"{'approved' if approve else 'rejected'} revoking secret {a.get('name', '')}"
        pending = [i for i in queue.list("pending") if i["args"].get("incident") == iid]
        store.update(iid, f"admin:{by}", verb, res["status"], status="needs-human" if not pending else None)
        notifier.send(f"{iid}: Admin {verb}", f"{by} {verb}. Result: {res['status']}.\nNew secret values must still be created by a person at the provider.",
                      ["owners", "security", "admin"], incident=iid)
    return {**item, "result": res}


def admin_release(store: IncidentStore, notifier: Notifier, incident_id: str, by: str, tb: Toolbox | None) -> dict:
    """The Admin releases a block that turned out to be a false alarm (re-enables the workflow)."""
    inc = store.get(incident_id)
    if not inc or not inc.get("block"):
        raise ValueError("this incident has no block to release")
    b = inc["block"]
    if not b.get("enforced"):
        res = {"status": "released-not-needed", "detail": "nothing was disabled on GitHub"}
    elif tb is None or tb.gh is None:
        res = {"status": "not-executed", "reason": "no GitHub connection configured"}
    else:
        res = tb.release_workflow(b["file"])
    store.update(incident_id, f"admin:{by}", f"RELEASED the block of {b['file']} (false alarm)", res["status"], status="closed")
    notifier.send(f"{incident_id}: Admin released the block (false alarm)", f"{by} released the block of {b['file']}. The pipeline may run again.",
                  ["owners", "security", "admin"], incident=incident_id)
    return {"incident": store.get(incident_id), "result": res}
