"""Tiny GitHub REST client (standard library only)."""
from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
import zipfile


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class GitHubClient:
    def __init__(self, token: str, repo: str):
        self.token, self.repo = token, repo
        self.base = f"https://api.github.com/repos/{repo}"

    def _headers(self):
        return {"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "cortexflow"}

    def _req(self, method: str, path: str, body: dict | None = None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=self._headers())
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read()
        return json.loads(raw) if raw else {}

    # ---- read ----
    def get_run(self, run_id: int) -> dict:
        return self._req("GET", f"/actions/runs/{run_id}")

    def list_open_issues(self, label: str = "cortexflow") -> list[dict]:
        return self._req("GET", f"/issues?state=open&labels={label}&per_page=50")

    def get_run_log(self, run_id: int, max_chars: int = 60000) -> str:
        """Download the log zip (GitHub answers with a redirect to a signed URL)."""
        opener = urllib.request.build_opener(_NoRedirect)
        req = urllib.request.Request(f"{self.base}/actions/runs/{run_id}/logs", headers=self._headers())
        try:
            opener.open(req, timeout=30)
            raise RuntimeError("expected a redirect to the log archive")
        except urllib.error.HTTPError as e:
            if e.code not in (301, 302, 307):
                raise
            url = e.headers["Location"]
        with urllib.request.urlopen(url, timeout=60) as r:  # signed URL: no auth header
            z = zipfile.ZipFile(io.BytesIO(r.read()))
        text = "\n".join(f"## {n}\n" + z.read(n).decode("utf-8", "ignore") for n in sorted(z.namelist()))
        return text[-max_chars:]

    # ---- write (the Toolbox decides whether these are allowed to run) ----
    def rerun_failed_jobs(self, run_id: int) -> dict:
        return self._req("POST", f"/actions/runs/{run_id}/rerun-failed-jobs")

    def disable_workflow(self, workflow_file: str) -> dict:
        return self._req("PUT", f"/actions/workflows/{workflow_file}/disable")

    def create_issue(self, title: str, body: str, labels: list[str]) -> dict:
        return self._req("POST", "/issues", {"title": title, "body": body, "labels": labels})


# ---- pull-request path used by the self-healing step (never pushes to the default branch) ----
def _gh_default_branch(self) -> str:
    return self._req("GET", "")["default_branch"]


def _gh_get_file(self, path: str, ref: str) -> dict:
    import base64
    d = self._req("GET", f"/contents/{path}?ref={ref}")
    return {"sha": d["sha"], "text": base64.b64decode(d["content"]).decode("utf-8", "replace")}


def _gh_create_branch(self, name: str, base: str) -> dict:
    sha = self._req("GET", f"/git/ref/heads/{base}")["object"]["sha"]
    return self._req("POST", "/git/refs", {"ref": f"refs/heads/{name}", "sha": sha})


def _gh_put_file(self, path: str, text: str, sha: str, branch: str, message: str) -> dict:
    import base64
    return self._req("PUT", f"/contents/{path}", {"message": message, "content": base64.b64encode(text.encode()).decode(),
                                                  "sha": sha, "branch": branch})


def _gh_create_pr(self, title: str, body: str, head: str, base: str) -> dict:
    return self._req("POST", "/pulls", {"title": title, "body": body, "head": head, "base": base})


for _f in (_gh_default_branch, _gh_get_file, _gh_create_branch, _gh_put_file, _gh_create_pr):
    setattr(GitHubClient, _f.__name__.replace("_gh_", ""), _f)


def _gh_cancel_run(self, run_id: int) -> dict:
    return self._req("POST", f"/actions/runs/{run_id}/cancel")


def _gh_list_failed_runs(self, per_page: int = 20) -> list[dict]:
    return self._req("GET", f"/actions/runs?status=failure&per_page={per_page}").get("workflow_runs", [])


for _f in (_gh_cancel_run, _gh_list_failed_runs):
    setattr(GitHubClient, _f.__name__.replace("_gh_", ""), _f)


def _gh_enable_workflow(self, workflow_file: str) -> dict:
    return self._req("PUT", f"/actions/workflows/{workflow_file}/enable")


GitHubClient.enable_workflow = _gh_enable_workflow


def _gh_delete_secret(self, name: str) -> dict:
    return self._req("DELETE", f"/actions/secrets/{name}")


def _gh_list_secret_names(self) -> list[str]:
    return [s["name"] for s in self._req("GET", "/actions/secrets?per_page=100").get("secrets", [])]


GitHubClient.delete_secret = _gh_delete_secret
GitHubClient.list_secret_names = _gh_list_secret_names
