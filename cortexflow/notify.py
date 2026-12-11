"""Email notifications. Every incident produces an email; a copy is always saved to the outbox folder (audit trail).
If SMTP is not configured the email is saved but NOT sent, and the result says so honestly."""
from __future__ import annotations

import json
import os
import re
import smtplib
import time
import uuid
from email.message import EmailMessage
from pathlib import Path

from .redact import redact


def _split(v: str) -> list[str]:
    return [x.strip() for x in re.split(r"[,;\s]+", v or "") if "@" in x]


class Notifier:
    """Recipient groups (env): CORTEXFLOW_NOTIFY_TO = owners/on-call (every incident),
    CORTEXFLOW_NOTIFY_SECURITY = security team (attacks, secrets), CORTEXFLOW_NOTIFY_ADMIN = admins (approvals needed)."""

    def __init__(self, outbox: str | None = None):
        self.outbox = Path(outbox or os.environ.get("CORTEXFLOW_OUTBOX", "outbox"))
        e = os.environ
        self.host, self.port = e.get("SMTP_HOST", "").strip(), int(e.get("SMTP_PORT") or 587)
        self.user, self.password = e.get("SMTP_USER", "").strip(), e.get("SMTP_PASSWORD", "")
        self.sender = e.get("SMTP_FROM", "").strip() or self.user or "cortexflow@localhost"
        self.groups = {"owners": _split(e.get("CORTEXFLOW_NOTIFY_TO", "")),
                       "security": _split(e.get("CORTEXFLOW_NOTIFY_SECURITY", "")),
                       "admin": _split(e.get("CORTEXFLOW_NOTIFY_ADMIN", ""))}

    @property
    def configured(self) -> bool:
        return bool(self.host)

    def recipients(self, groups: list[str]) -> list[str]:
        out = []
        for g in groups:
            out += [a for a in self.groups.get(g, []) if a not in out]
        return out

    def send(self, subject: str, body: str, groups: list[str], urgent: bool = False, incident: str = "") -> dict:
        to = self.recipients(groups)
        subject = redact(subject)[:200]
        body = redact(body)
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "subject": subject, "groups": groups, "to": to,
               "urgent": urgent, "incident": incident, "status": "", "detail": ""}
        msg = EmailMessage()
        msg["From"], msg["To"] = self.sender, ", ".join(to) or "(no recipients configured)"
        msg["Subject"] = ("[URGENT] " if urgent else "") + subject
        if urgent:
            msg["X-Priority"] = "1"
        msg.set_content(body)
        if not to:
            rec.update(status="no-recipients", detail="set CORTEXFLOW_NOTIFY_TO / _SECURITY / _ADMIN in .env")
        elif not self.configured:
            rec.update(status="saved-not-sent", detail="SMTP is not configured (set SMTP_HOST, SMTP_USER, SMTP_PASSWORD in .env)")
        else:
            try:
                with smtplib.SMTP(self.host, self.port, timeout=20) as s:
                    if self.port != 25:
                        try:
                            s.starttls()
                        except smtplib.SMTPNotSupportedError:
                            pass
                    if self.user:
                        s.login(self.user, self.password)
                    s.send_message(msg)
                rec.update(status="sent", detail=f"via {self.host}")
            except Exception as e:  # a mail problem must never stop the agent
                rec.update(status="error", detail=str(e)[:200])
        try:
            self.outbox.mkdir(parents=True, exist_ok=True)
            stem = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4] + "-" + re.sub(r"[^A-Za-z0-9]+", "-", subject)[:40]
            (self.outbox / f"{stem}.eml").write_bytes(bytes(msg))
            with open(self.outbox / "log.jsonl", "a") as f:
                f.write(json.dumps(rec) + "\n")
        except OSError:
            pass
        return rec

    def history(self, n: int = 30) -> list[dict]:
        try:
            lines = (self.outbox / "log.jsonl").read_text().splitlines()
        except OSError:
            return []
        return [json.loads(l) for l in lines[-n:]][::-1]
