# Evidence vault: where every pipeline run lands its signed evidence bundle.
#
# WORM via S3 Object Lock. Mode and retention are variables (variables.tf):
# GOVERNANCE, 90 days. Why GOVERNANCE and not COMPLIANCE: in this 30-day sandbox
# the ability to remove a mistaken object and tear down after grading outweighs
# the last step of tamper resistance. The bucket policy below narrows the gap:
# only the named break-glass user (and the account root) may bypass retention or
# delete the bucket. The pipeline identity can write evidence but never bypass.
# Every bypass attempt is an S3 data event in CloudTrail (hardening-cloudtrail.tf).
#
# Single account: acceptable for the capstone per the brief. In production the
# vault lives in a separate evidence account, in COMPLIANCE mode.
#
# HIPAA 164.312(c)(1) Integrity, 164.316(b)(2)(i) Retention of documentation,
# 164.312(b) Audit controls.

locals {
  vault_name = "${local.name_prefix}-evidence-vault-${local.suffix}"

  # Principals allowed to bypass Object Lock retention or delete the bucket.
  vault_break_glass_arns = [
    "arn:aws:iam::${data.aws_caller_identity.current.account_id}:user/${var.vault_break_glass_user}",
    "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root",
  ]
}

# Accepted: RA-002 (RISK-ACCEPTANCES.md). Access to the vault is recorded by
# CloudTrail S3 data events, which carry the caller's identity.
#trivy:ignore:AWS-0089:exp:2027-03-12
resource "aws_s3_bucket" "vault" {
  bucket              = local.vault_name
  object_lock_enabled = true # can only be set when the bucket is created
}

resource "aws_s3_bucket_versioning" "vault" {
  bucket = aws_s3_bucket.vault.id
  versioning_configuration {
    status = "Enabled" # Object Lock requires versioning
  }
}

resource "aws_s3_bucket_object_lock_configuration" "vault" {
  bucket = aws_s3_bucket.vault.id

  rule {
    default_retention {
      mode = var.vault_lock_mode
      days = var.vault_retention_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.vault]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "vault" {
  bucket = aws_s3_bucket.vault.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.phi.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "vault" {
  bucket                  = aws_s3_bucket.vault.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "vault" {
  bucket = aws_s3_bucket.vault.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.vault.arn, "${aws_s3_bucket.vault.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        # Only break-glass may shorten or skip retention, or delete the bucket.
        Sid       = "DenyLockBypassExceptBreakGlass"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:BypassGovernanceRetention", "s3:DeleteBucket"]
        Resource  = [aws_s3_bucket.vault.arn, "${aws_s3_bucket.vault.arn}/*"]
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = local.vault_break_glass_arns } }
      },
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.vault]
}
