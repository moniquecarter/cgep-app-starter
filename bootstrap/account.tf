# Account-wide guardrail (live Prowler HIPAA scan, 2026-12-12:
# s3_account_level_public_access_blocks). No bucket in this account can be made
# public, whatever its own settings say. Account baseline, so it lives in the
# admin-applied bootstrap, not in the workload pipeline.
#
# HIPAA 164.312(a)(1) Access control · NIST 800-53 AC-3

resource "aws_s3_account_public_access_block" "this" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
