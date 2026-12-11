"""Classify CI failures from log text so the agent knows: retry, fix, or escalate?
Covers npm/pip/Maven/Gradle/Go/Rust/.NET/Docker/Terraform/Kubernetes style logs.

Root-cause logic: an upstream problem (runner, disk, network, auth, dependency...) is chosen over the build/test
errors that follow it, recovered warnings are down-weighted, and the failing step + log line are reported."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

# key, transient?, summary, suggestion, patterns   (order breaks ties)
CATEGORIES = [
    ("network_flaky", True, "Temporary network / registry problem",
     "Safe to retry. If it keeps happening, add dependency caching or retry logic.",
     [r"ETIMEDOUT", r"ECONNRESET", r"EAI_AGAIN", r"socket hang up", r"Could not resolve host",
      r"Connection (timed out|reset)", r"Read timed out", r"TLS handshake timeout", r"rate limit exceeded",
      r"toomanyrequests", r"Temporary failure in name resolution", r"RPC failed", r"remote end hung up",
      r"unexpected EOF", r"\b50[234]\b[^\n]*(Bad Gateway|Unavailable|Timeout)", r"Received HTTP status 5\d\d",
      r"Operation timed out", r"\bENOTFOUND\b", r"trouble with your network connection", r"i/o timeout"]),
    ("runner_issue", True, "The CI runner itself had a problem",
     "Safe to retry - a new runner will be used.",
     [r"runner has received a shutdown signal", r"lost communication with the server",
      r"hosted runner encountered an error", r"The runner is no longer",
      r"Runner\.Worker[^\n]*exited unexpectedly", r"encountered an error while running your job", r"Error Type: Disconnect"]),
    ("out_of_memory", False, "The job ran out of memory",
     "Reduce parallelism, raise memory limits, or use a larger runner.",
     [r"heap out of memory", r"exit code 137", r"OOMKilled", r"MemoryError", r"\bKilled\b",
      r"OutOfMemoryError", r"std::bad_alloc", r"Cannot allocate memory"]),
    ("disk_full", False, "The runner ran out of disk space",
     "Clean caches/artifacts, prune Docker images, or free space before the build step.",
     [r"No space left on device", r"ENOSPC", r"disk full", r"Disk quota exceeded"]),
    ("timeout", False, "The job exceeded its time limit (possible hang)",
     "Find the step that hangs; raise timeout-minutes only if the work is legitimately long.",
     [r"exceeded the maximum execution time", r"The operation was canceled", r"timed out after \d+",
      r"Timed out waiting", r"context deadline exceeded"]),
    ("dependency_error", False, "A dependency could not be installed or imported",
     "Check the package name/version, regenerate the lock file, and verify the registry is reachable.",
     [r"npm ERR! (code )?E?404", r"ERESOLVE", r"No matching distribution found", r"ModuleNotFoundError",
      r"Cannot find module", r"Could not find a version that satisfies", r"Failed to resolve dependencies",
      r"Could not resolve dependencies", r"Unable to locate package", r"Unable to resolve dependency",
      r"cannot find module providing package", r"failed to select a version", r"ImportError: cannot import"]),
    ("missing_secret", False, "A required secret or variable is missing",
     "Add the secret in Settings > Secrets and variables > Actions (never hard-code it).",
     [r"secret [^\n]*(not found|not set|is empty|missing|not provided)", r"[Rr]equired secret",
      r"Input required and not supplied", r"environment variable [^\n]*(not set|is required|missing)",
      r"Context access might be invalid", r"No value for required variable",
      r"\b[A-Z][A-Z_]{3,} (is )?(not set|is empty)", r"Unrecognized named-value"]),
    ("permission_auth", False, "Authentication or permission problem",
     "Check the token's scopes and the workflow `permissions:` block. If you did not change them, treat as suspicious.",
     [r"Permission denied", r"Resource not accessible by integration", r"403 Forbidden", r"Bad credentials",
      r"401 Unauthorized", r"authentication failed", r"denied: requested access", r"could not read Username",
      r"Host key verification failed", r"AccessDenied", r"is not authorized to perform", r"ExpiredToken",
      r"E403", r"unauthorized: authentication required", r"Permission to [^\n]* denied",
      r"protected branch hook declined", r"returned error: 40[13]"]),
    ("docker_error", False, "Docker build or daemon problem",
     "Check the Dockerfile, base image tag, and registry login.",
     [r"docker: Error", r"failed to solve", r"Cannot connect to the Docker daemon", r"manifest unknown",
      r"pull access denied", r"Error response from daemon", r"dockerfile parse error"]),
    ("infra_error", False, "Deployment / infrastructure problem",
     "Check cluster or Terraform state: release stale locks, verify image names and cluster access.",
     [r"Error acquiring the state lock", r"CrashLoopBackOff", r"ImagePullBackOff", r"Error from server",
      r"Error: Unsupported argument", r"Back-off restarting"]),
    ("build_error", False, "The code does not compile / build",
     "Read the first error below - later errors are usually knock-on effects.",
     [r"SyntaxError", r"IndentationError", r"error TS\d+", r"compilation failed", r"error: could not compile",
      r"Build failed", r"cannot find symbol", r"undefined reference", r"error CS\d+", r"BUILD FAILURE",
      r"COMPILATION ERROR", r"error\[E\d+\]", r"Module not found: Error", r"ld returned 1 exit status",
      r"make: \*\*\*"]),
    ("lint_error", False, "Code style / lint check failed",
     "Run the formatter/linter locally and commit the fixes.",
     [r"\beslint\b", r"flake8", r"\bruff\b", r"Prettier", r"✖ \d+ problems?", r"pylint", r"\bmypy\b",
      r"would reformat", r"\bisort\b", r"golangci-lint", r"clippy", r"checkstyle", r"Found \d+ errors? in",
      r"^\S+:\d+:\d+: [EFWC]\d{3} "]),
    ("test_failure", False, "One or more tests failed",
     "Reproduce locally with the failing test name; check the most recent code change.",
     [r"\bFAILED\b", r"AssertionError", r"\b[1-9]\d* failed\b", r"Tests?:\s+[1-9]\d* failed",
      r"npm ERR! Test failed", r"^\s*FAIL\s+\S+", r"--- FAIL:", r"test result: FAILED",
      r"Failures: [1-9]", r"Failed!\s+-\s+Failed: [1-9]"]),
]
_COMPILED = [(k, t, s, g, [re.compile(p, 0 if k == "test_failure" else re.I) for p in pats])
             for k, t, s, g, pats in CATEGORIES]
ERROR_LINE = re.compile(r"(error|fail|exception|denied|fatal|killed)", re.I)

# Upstream causes first: an environment / dependency problem explains the build or test errors that follow it.
CAUSAL_ORDER = ["runner_issue", "disk_full", "out_of_memory", "network_flaky", "permission_auth", "missing_secret",
                "dependency_error", "docker_error", "infra_error", "timeout", "build_error", "lint_error", "test_failure"]
DOWNSTREAM = {"build_error", "lint_error", "test_failure"}
WEAK = re.compile(r"^\s*(##\[warning\]|warning\b|warn\b|\[warn|npm warn|info\b|debug\b|notice\b)", re.I)
STEP = [re.compile(r"^##\[group\](.+)"), re.compile(r"^## (.+)"), re.compile(r"^Run (.+)"), re.compile(r"^Step \d+/\d+ : (.+)")]


@dataclass
class Diagnosis:
    category: str
    confidence: float
    transient: bool
    summary: str
    suggestion: str
    evidence: list[str] = field(default_factory=list)
    last_errors: list[str] = field(default_factory=list)
    line_no: int = 0
    step: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _step_before(lines: list[str], idx: int) -> str:
    for j in range(idx, -1, -1):
        for rx in STEP:
            m = rx.match(lines[j].strip())
            if m:
                return m.group(1).strip()[:100]
    return ""


def classify(log: str) -> Diagnosis:
    lines = (log or "").splitlines()
    found = {}
    for key, transient, summary, sugg, pats in _COMPILED:
        hits = [(i, l.strip()[:200], bool(WEAK.match(l))) for i, l in enumerate(lines) if any(p.search(l) for p in pats)]
        if hits:
            found[key] = (transient, summary, sugg, hits)
    last = [l.strip()[:200] for l in lines if ERROR_LINE.search(l)][-8:]
    if not found:
        return Diagnosis("unknown", 0.2, False, "Could not recognise this failure pattern",
                         "Needs the LLM analysis (set the API key) or a human to read the log.", [], last)
    strong = lambda hits: [h for h in hits if not h[2]]
    score = {k: len(strong(v[3])) + 0.25 * (len(v[3]) - len(strong(v[3]))) for k, v in found.items()}
    best = None
    for key, *_ in _COMPILED:  # category order breaks ties
        if key in found and (best is None or score[key] > score[best]):
            best = key
    if best in DOWNSTREAM:  # root cause = the earliest real failure, not the knock-on errors after it
        first = min([h[0] for h in strong(found[best][3])] or [found[best][3][0][0]])
        for up in CAUSAL_ORDER[:CAUSAL_ORDER.index(best)]:
            if up in found and strong(found[up][3]) and min(h[0] for h in strong(found[up][3])) < first:
                best = up
                break
    transient, summary, sugg, hits = found[best]
    ordered = strong(hits) + [h for h in hits if h[2]]
    idx = ordered[0][0]
    conf = min(0.95, 0.5 + 0.15 * score[best])
    return Diagnosis(best, conf, transient, summary, sugg, [h[1] for h in ordered][:5], last, idx + 1, _step_before(lines, idx))
