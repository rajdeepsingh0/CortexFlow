import os
import sys

if not os.environ.get("DEPLOY_TOKEN"):
    print("Error: Input required and not supplied: DEPLOY_TOKEN")
    print("Error: secret DEPLOY_TOKEN is not set for this repository")
    sys.exit(1)
print("deploy token present")
