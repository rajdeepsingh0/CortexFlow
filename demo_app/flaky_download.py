"""Simulates a download step that fails on the first attempt only (a transient network problem).
GitHub sets GITHUB_RUN_ATTEMPT=1 on the first run and 2 on a re-run, so a re-run succeeds."""
import os
import sys

attempt = int(os.environ.get("GITHUB_RUN_ATTEMPT", "1"))
if attempt == 1:
    print("npm ERR! code ETIMEDOUT")
    print("npm ERR! errno ETIMEDOUT")
    print("npm ERR! network request to https://registry.npmjs.org/left-pad failed, reason: connect ETIMEDOUT 104.16.0.35:443")
    print("npm ERR! network This is a problem related to network connectivity.")
    sys.exit(1)
print(f"download ok on attempt {attempt}")
