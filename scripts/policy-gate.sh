#!/usr/bin/env bash
# scripts/policy-gate.sh <plan.json> <evidence_dir>
#
# Runs the HIPAA policy suite (policies/) against a Terraform plan in JSON form.
# Writes conftest.json (machine-readable) and conftest.txt (human-readable) to the
# evidence directory. Exit code is the gate: 0 pass, non-zero fail. Fails closed:
# a missing or empty plan is a failure, not a pass.
set -euo pipefail

PLAN_JSON="${1:?usage: policy-gate.sh <plan.json> <evidence_dir>}"
OUT="${2:?usage: policy-gate.sh <plan.json> <evidence_dir>}"
POLICY_DIR="$(cd "$(dirname "$0")/.." && pwd)/policies"
mkdir -p "$OUT"

if [[ ! -s "$PLAN_JSON" ]]; then
  echo "policy-gate: FAIL (no plan JSON at $PLAN_JSON)" | tee "$OUT/conftest.txt"
  exit 1
fi

set +e
conftest test "$PLAN_JSON" --policy "$POLICY_DIR" --all-namespaces --no-color | tee "$OUT/conftest.txt"
STATUS=${PIPESTATUS[0]}
conftest test "$PLAN_JSON" --policy "$POLICY_DIR" --all-namespaces --output json > "$OUT/conftest.json"
set -e

if [[ $STATUS -eq 0 ]]; then
  echo "policy-gate: PASS"
else
  echo "policy-gate: FAIL"
fi
exit "$STATUS"
