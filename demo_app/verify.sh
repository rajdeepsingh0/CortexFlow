#!/usr/bin/env bash
# Proof that a repair works. CortexFlow passes the failed log in CORTEXFLOW_FAILED_LOG, so only the broken part is checked.
set -e
log="${CORTEXFLOW_FAILED_LOG:-}"
if echo "$log" | grep -q "No module named"; then
  pip install -q -r demo_app/requirements.txt
  python demo_app/report.py
elif echo "$log" | grep -qi "AssertionError\|FAILED (failures"; then
  python -m unittest discover -s demo_app/tests
else
  python -m unittest discover -s demo_app/tests && python demo_app/report.py
fi
