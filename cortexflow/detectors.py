"""Rule-based threat detectors for GitHub Actions workflows (supply-chain attacks of the Megalodon type).

Everything here is deterministic and works offline, so the agent has a trustworthy
"eyes" layer even when no LLM is available.
Reference incident: the May 2026 "Megalodon" campaign (see README); its published indicators are included below.
"""
from __future__ import annotations

import ipaddress
import re
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    file: str = ""
    line: int = 0
    evidence: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def max_severity(findings: list[Finding]) -> str:
    if not findings:
        return "none"
    return max((f.severity for f in findings), key=lambda s: SEV[s])


# --- Indicators of compromise (IOCs) from the reference incident + generic malicious patterns -------------
LINE_RULES = [
    ("IOC_C2_IP", "critical", r"216\.126\.225\.129", "Known command-and-control IP from the reference incident"),
    ("IOC_PAYLOAD_PREFIX", "critical", r"Q0I9Imh0dHA6Ly8yMTYu", "Base64 prefix seen in the reference incident's payloads"),
    ("IOC_MARKER", "high", r"megalodon", "Contains the reference incident's campaign marker"),
    ("REVERSE_SHELL", "critical", r"(/dev/tcp/|bash\s+-i\s*>&|\b(nc|ncat|netcat)\b[^\n]*\s-e\s|socat[^\n]*exec:)", "Reverse shell (gives an attacker remote control)"),
    ("CRYPTO_MINER", "critical", r"(xmrig|minerd|stratum\+tcp|cryptonight|minexmr|nicehash)", "Cryptocurrency miner"),
    ("BASE64_TO_SHELL", "high", r"base64\s+(-d|--decode)[^\n]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", "Decodes hidden base64 and runs it"),
    ("BASE64_DECODE", "medium", r"base64\s+(-d|--decode)", "Decodes base64 at runtime (fine for keystores, also used to hide malware)"),
    ("BASE64_BLOB", "high", r"[A-Za-z0-9+/]{120,}={0,2}", "Very long base64-looking blob (possible hidden payload)"),
    ("HEX_BLOB", "high", r"(\\x[0-9a-f]{2}){20,}", "Long hex-escaped blob (possible hidden payload)"),
    ("CURL_PIPE_INTERPRETER", "medium", r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+(-\w+\s+)*)?(ba|z|da|k)?sh\b|\b(curl|wget)\b[^\n|]*\|\s*(python3?|perl|ruby|node)\b", "Downloads a script and runs it immediately (risky; verify the source)"),
    ("EVAL_DOWNLOAD", "high", r"(eval|bash\s+-c|sh\s+-c)\s+[\"']?\$\(\s*(curl|wget)", "Runs code fetched from the network"),
    ("POWERSHELL_PAYLOAD", "high", r"(powershell(\.exe)?[^\n]*\s-(enc|encodedcommand)\b|Invoke-Expression|\bIEX\b[^\n]*(New-Object|DownloadString)|DownloadString\()", "Encoded / downloaded PowerShell"),
    ("READ_PROC_ENVIRON", "high", r"/proc/(\*|self|\d+|\$\w+)/environ", "Reads other processes' environment variables (secret theft)"),
    ("DUMP_ALL_SECRETS", "high", r"toJSON\(\s*secrets\s*\)", "Dumps every repository secret"),
    ("SECRET_ENCODED_OUT", "high", r"(base64|xxd|\brev\b|openssl\s+enc)[^\n]*\$\{\{\s*secrets\.|\$\{\{\s*secrets\.[^\n]*\|\s*(base64|xxd|rev|openssl)", "Encodes a secret before sending it somewhere"),
    ("ENV_DUMP_PIPED", "high", r"\b(printenv|env|set)\b\s*\|\s*(curl|wget|nc|base64)", "Pipes the whole environment (all secrets) to a network/encoding tool"),
    ("OIDC_TOKEN_ACCESS", "medium", r"ACTIONS_ID_TOKEN_REQUEST_(URL|TOKEN)", "Reads the cloud OIDC token directly (check this is expected)"),
    ("READ_CLOUD_CREDS", "high", r"\b(cat|cp|tar|zip|base64|curl|wget|scp|rsync|xxd|head|tail|grep)\b[^\n|;&]*(\.aws/credentials|\.ssh/id_|id_rsa|\.kube/config|\.git-credentials)", "Reads and handles cloud / SSH / Kubernetes credentials"),
    ("CRED_PATH_MENTION", "medium", r"(\.aws/credentials|\.ssh/id_|id_rsa|\.kube/config|\.git-credentials)", "Mentions credential files (check this is expected)"),
    ("READ_CONFIG_FILES", "medium", r"(\.npmrc|\.docker/config\.json)", "Reads registry credential files (check this is expected)"),
    ("PERMISSIONS_WRITE_ALL", "high", r"permissions:\s*write-all", "Gives the workflow write access to everything"),
]
LINE_RULES = [(r, s, re.compile(p, re.I), m) for r, s, p, m in LINE_RULES]

_LOCAL_NETS = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12")]
RAW_IP_ANY = re.compile(r"https?://(\d{1,3}(?:\.\d{1,3}){3})")


def _external_raw_ip(line: str) -> bool:
    """True if the line calls a raw IP that is not loopback / private (health checks on 127.0.0.1 are normal)."""
    for m in RAW_IP_ANY.finditer(line):
        try:
            ip = ipaddress.ip_address(m.group(1))
        except ValueError:
            continue
        if not any(ip in n for n in _LOCAL_NETS):
            return True
    return False


NET_TOOL = re.compile(r"\b(curl|wget|nc|ncat|Invoke-WebRequest)\b", re.I)
SEND_FLAGS = re.compile(r"(-X\s*POST|--data|\s-d\s|--post-data|\s-F\s|--upload-file|\s-T\s)")
INJECTION = re.compile(
    r"\$\{\{\s*(github\.event\.(issue|pull_request|comment|review|review_comment|head_commit|commits|discussion)\b[^}]*"
    r"\.(title|body|message|name|label|ref|email)|github\.head_ref)[^}]*\}\}"
)
KEY_ASSIGN = re.compile(r"\s*(?:-\s*)?([\w-]+):\s*['\"]?\$\{\{")
UNPINNED = re.compile(r"uses:\s*([\w.-]+/[\w./-]+)@([^\s#]+)")
EXFIL_SERVICES = re.compile(
    r"(webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app)|oast\.(fun|me|pro|live|site)|interact\.sh|"
    r"burpcollaborator|discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|pastebin\.com/raw|transfer\.sh|file\.io)", re.I)
SUSPICIOUS_FILENAMES = {"optimize-build.yml", "optimize-build.yaml"}

SUSPICIOUS_AUTHORS = {"build-bot", "auto-ci", "ci-bot", "pipeline-bot", "build-system"}
SUSPICIOUS_DOMAINS = {"automated.dev", "noreply.dev", "github-ci.com", "actions-bot.com"}
SUSPICIOUS_MESSAGES = {
    "ci: add build optimization step",
    "chore: optimize pipeline runtime",
    "chore: update ci/cd pipeline",
}
FORGED_DATE_PREFIX = "2001-09-17"


def _logical_lines(text: str):
    """Yield (line_number, text) merging backslash-continued shell lines."""
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        if not buf:
            start = i
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        yield start, buf + raw
        buf = ""
    if buf:
        yield start, buf


def scan_text(text: str, filename: str = "") -> list[Finding]:
    """Scan any text (workflow file or CI log) for suspicious patterns."""
    findings: dict[tuple, Finding] = {}

    def add(rule, sev, msg, line, ev):
        findings.setdefault((rule, line), Finding(rule, sev, msg, filename, line, ev.strip()[:160]))

    for ln, line in _logical_lines(text):
        for rule, sev, rx, msg in LINE_RULES:
            if rx.search(line):
                add(rule, sev, msg, ln, line)
        if NET_TOOL.search(line) and _external_raw_ip(line):
            if SEND_FLAGS.search(line):
                add("EXFIL_TO_RAW_IP", "critical", "Sends data to a raw IP address (likely secret exfiltration)", ln, line)
            else:
                add("REQUEST_TO_RAW_IP", "high", "Network request to a raw IP address", ln, line)
        if NET_TOOL.search(line) and EXFIL_SERVICES.search(line):
            if SEND_FLAGS.search(line):
                add("EXFIL_TO_SERVICE", "critical", "Uploads data to a known exfiltration / throwaway service", ln, line)
            else:
                add("REQUEST_TO_EXFIL_SERVICE", "high", "Contacts a known exfiltration / throwaway service", ln, line)
        if INJECTION.search(line):
            m = KEY_ASSIGN.match(line)
            if not (m and m.group(1) != "run"):  # env: X: ${{ }} is the SAFE pattern
                add("SCRIPT_INJECTION", "medium", "Untrusted GitHub data used inside a script (injection risk)", ln, line)
        m = UNPINNED.search(line)
        if m and not re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
            add("UNPINNED_ACTION", "low", f"Action {m.group(1)} is not pinned to a commit SHA", ln, line)

    if (
        "pull_request_target" in text
        and "actions/checkout" in text
        and re.search(r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref", text)
    ):
        add("PR_TARGET_UNTRUSTED_CHECKOUT", "high",
            "pull_request_target checks out untrusted PR code with privileged token", 0, "pull_request_target")
    return sorted(findings.values(), key=lambda f: (f.line, f.rule))


def check_commits(records: list[dict]) -> list[Finding]:
    """records: dicts with sha, author, email, date, subject (commits touching workflows)."""
    out = []
    for r in records:
        strong, weak = [], []
        if r.get("author", "").lower() in SUSPICIOUS_AUTHORS:
            strong.append(f"bot-like author '{r['author']}'")
        domain = r.get("email", "").lower().rsplit("@", 1)[-1]
        if any(domain == d or domain.endswith("." + d) for d in SUSPICIOUS_DOMAINS):
            strong.append(f"suspicious email domain '{domain}'")
        if r.get("date", "").startswith(FORGED_DATE_PREFIX):
            strong.append("forged commit date 2001-09-17")
        if r.get("subject", "").strip().lower() in SUSPICIOUS_MESSAGES:
            weak.append("known campaign commit message")
        if not (strong or weak):
            continue
        sev = "critical" if len(strong) >= 2 else "high" if strong else "medium"
        out.append(Finding("SUSPICIOUS_WORKFLOW_COMMIT", sev,
                           "Workflow changed by a suspicious commit: " + "; ".join(strong + weak),
                           "", 0, f"{r.get('sha', '')[:10]} {r.get('author', '')} <{r.get('email', '')}>"))
    return out


def git_workflow_commits(path: str, limit: int = 200) -> list[dict]:
    try:
        out = subprocess.run(
            ["git", "-C", path, "log", f"-n{limit}", "--format=%H%x1f%an%x1f%ae%x1f%aI%x1f%s", "--", ".github/workflows"],
            capture_output=True, text=True, timeout=30, check=True).stdout
    except Exception:
        return []
    recs = []
    for row in out.splitlines():
        p = row.split("\x1f")
        if len(p) == 5:
            recs.append(dict(sha=p[0], author=p[1], email=p[2], date=p[3], subject=p[4]))
    return recs


@dataclass
class ScanReport:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0

    @property
    def verdict(self) -> str:
        return max_severity(self.findings)

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "count": len(self.findings), "files_scanned": self.files_scanned,
                "findings": [f.to_dict() for f in self.findings]}


def scan_repo(path: str = ".", include_git: bool = True) -> ScanReport:
    root = Path(path)
    rep = ScanReport()
    wf_dir = root / ".github" / "workflows"
    files = sorted(list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))) if wf_dir.exists() else []
    for f in files:
        rep.files_scanned += 1
        rel = str(f.relative_to(root))
        rep.findings += scan_text(f.read_text(errors="ignore"), rel)
        if f.name.lower() in SUSPICIOUS_FILENAMES:
            rep.findings.append(Finding("IOC_FILENAME", "high", "Workflow file name matches the reference incident", rel, 0, f.name))
    if include_git:
        rep.findings += check_commits(git_workflow_commits(path))
    rep.findings.sort(key=lambda f: -SEV[f.severity])
    return rep


def blast_radius(workflow_text: str) -> dict:
    """What could a bad workflow reach? Tells the human exactly what to rotate first."""
    secrets = sorted(set(re.findall(r"secrets\.([A-Za-z_][A-Za-z0-9_]*)", workflow_text)))
    writes = sorted(set(re.findall(r"^\s*(contents|id-token|packages|actions|pull-requests|issues|deployments):\s*write\b",
                                   workflow_text, re.M)))
    return {"secrets": secrets, "all_secrets_exposed": bool(re.search(r"toJSON\(\s*secrets\s*\)", workflow_text)),
            "write_permissions": writes, "can_request_cloud_token": "id-token: write" in workflow_text}
