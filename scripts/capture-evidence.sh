#!/usr/bin/env bash
# scripts/capture-evidence.sh <evidence_dir> <vault_bucket> <run_id> <commit_sha>
#
# Bundles an evidence directory, hashes it, signs it keyless with Cosign
# (GitHub OIDC identity, recorded in the public Sigstore transparency log), and
# uploads bundle + hash + signature + receipt to the Object Lock vault under
# runs/<run_id>/. The vault's default retention locks every object on arrival.
set -euo pipefail

EVIDENCE_DIR="${1:?usage: capture-evidence.sh <evidence_dir> <vault> <run_id> <sha>}"
VAULT="${2:?missing vault}"
RUN_ID="${3:?missing run_id}"
SHA="${4:?missing commit sha}"

BUNDLE="evidence-${RUN_ID}-${SHA}.tar.gz"
PREFIX="runs/${RUN_ID}"

tar -czf "$BUNDLE" -C "$EVIDENCE_DIR" .
sha256sum "$BUNDLE" | awk '{print $1}' > "${BUNDLE}.sha256"
cosign sign-blob --yes --bundle "${BUNDLE}.sig.bundle" "$BUNDLE"

for f in "$BUNDLE" "${BUNDLE}.sha256" "${BUNDLE}.sig.bundle"; do
  aws s3 cp --only-show-errors "$f" "s3://${VAULT}/${PREFIX}/${f}"
done

VERSION_ID=$(aws s3api head-object --bucket "$VAULT" --key "${PREFIX}/${BUNDLE}" --query VersionId --output text)
RETAIN_UNTIL=$(aws s3api get-object-retention --bucket "$VAULT" --key "${PREFIX}/${BUNDLE}" \
  --query Retention.RetainUntilDate --output text)

cat > receipt.json <<JSON
{
  "run_id": "${RUN_ID}",
  "commit": "${SHA}",
  "vault": "${VAULT}",
  "bundle_key": "${PREFIX}/${BUNDLE}",
  "version_id": "${VERSION_ID}",
  "sha256": "$(cat "${BUNDLE}.sha256")",
  "retain_until": "${RETAIN_UNTIL}",
  "uploaded_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
JSON
aws s3 cp --only-show-errors receipt.json "s3://${VAULT}/${PREFIX}/receipt.json"

echo "evidence: s3://${VAULT}/${PREFIX}/${BUNDLE}"
echo "sha256:   $(cat "${BUNDLE}.sha256")"
echo "locked until: ${RETAIN_UNTIL}"
