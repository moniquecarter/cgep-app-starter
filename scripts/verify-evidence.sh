#!/usr/bin/env bash
# scripts/verify-evidence.sh <run_id> [--vault <bucket>] [--profile <aws profile>]
#
# The three checks an assessor runs on a pipeline run's evidence:
#   1. Integrity     - SHA-256 of the bundle matches the stored hash
#   2. Authenticity  - Cosign signature verifies against the public Sigstore log,
#                      and was made by THIS repo's grc-gate workflow
#   3. Preservation  - Object Lock retention on the bundle is still active
# Prints CHAIN INTACT only if all three hold.
set -euo pipefail

RUN_ID="${1:?usage: verify-evidence.sh <run_id> [--vault <bucket>] [--profile <p>]}"
shift
VAULT="${EVIDENCE_VAULT:-}"
PROFILE_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --vault)   VAULT="$2"; shift 2 ;;
    --profile) PROFILE_ARGS=(--profile "$2"); shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$VAULT" ]] || { echo "Set --vault or EVIDENCE_VAULT" >&2; exit 2; }

REPO="${GITHUB_REPOSITORY_FOR_VERIFY:-moniquecarter/cgep-app-starter}"
IDENTITY="^https://github\.com/${REPO}/\.github/workflows/grc-gate\.yml@"

if command -v sha256sum >/dev/null 2>&1; then SHASUM=(sha256sum)
else SHASUM=(shasum -a 256); fi

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT; cd "$WORK"
PREFIX="runs/${RUN_ID}"

aws "${PROFILE_ARGS[@]}" s3 cp --only-show-errors "s3://${VAULT}/${PREFIX}/" . --recursive \
  --exclude "*" --include "evidence-*.tar.gz*" --include "receipt.json"
BUNDLE=$(ls evidence-*.tar.gz | head -1)

# 1. Integrity
EXPECTED=$(cat "${BUNDLE}.sha256")
ACTUAL=$("${SHASUM[@]}" "$BUNDLE" | awk '{print $1}')
[[ "$EXPECTED" == "$ACTUAL" ]] || { echo "FAIL: SHA-256 mismatch"; exit 1; }
echo "1. integrity:    sha256 ${ACTUAL}"

# 2. Authenticity + timestamp (Rekor transparency log)
cosign verify-blob \
  --bundle "${BUNDLE}.sig.bundle" \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "$BUNDLE" >/dev/null
echo "2. authenticity: signed by ${REPO} grc-gate workflow (Sigstore)"

# 3. Preservation
RETAIN_UNTIL=$(aws "${PROFILE_ARGS[@]}" s3api get-object-retention \
  --bucket "$VAULT" --key "${PREFIX}/${BUNDLE}" \
  --query 'Retention.RetainUntilDate' --output text)
MODE=$(aws "${PROFILE_ARGS[@]}" s3api get-object-retention \
  --bucket "$VAULT" --key "${PREFIX}/${BUNDLE}" \
  --query 'Retention.Mode' --output text)
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)
[[ "$RETAIN_UNTIL" > "$NOW" ]] || { echo "FAIL: retention expired (${RETAIN_UNTIL})"; exit 1; }
echo "3. preservation: Object Lock ${MODE} until ${RETAIN_UNTIL}"

echo "CHAIN INTACT for run ${RUN_ID}"
