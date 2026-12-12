######################################################################
# Hardening overrides for the starter's uploads bucket
# (aws_s3_bucket.uploads in main.tf stays unchanged; these resources
# attach to it by reference).
######################################################################

# GAP-01 · HIPAA 164.312(a)(2)(iv) · Prowler AWS-0132
# Encrypt every new object with Acme's customer-managed key instead of the
# AWS-managed SSE-S3 default.
resource "aws_s3_bucket_server_side_encryption_configuration" "uploads" {
  bucket = aws_s3_bucket.uploads.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.phi.arn
    }
    # S3 Bucket Keys cut KMS requests (and cost) by reusing a bucket-level
    # data key; the CMK still protects it.
    bucket_key_enabled = true
  }
}

# GAP-03 · HIPAA 164.312(e)(1) Transmission Security
# Refuse any request that doesn't use TLS. (Prowler does not check this;
# a Rego policy will.)
resource "aws_s3_bucket_policy" "uploads_tls_only" {
  bucket = aws_s3_bucket.uploads.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.uploads.arn, "${aws_s3_bucket.uploads.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })

  # The public-access block must exist first, or S3 can reject the policy.
  depends_on = [aws_s3_bucket_public_access_block.uploads]
}

# GAP-04 · HIPAA 164.308(a)(7) Contingency Plan · Prowler AWS-0090
# Keep every version of every object, so an overwrite or delete of PHI
# can be undone.
resource "aws_s3_bucket_versioning" "uploads" {
  bucket = aws_s3_bucket.uploads.id

  versioning_configuration {
    status = "Enabled"
  }
}

# HIPAA 164.312(a)(1) Access Control · Prowler AWS-0086, 0087, 0091, 0093, 0094
# AWS turns these on by default for new buckets; declaring them in code
# makes the setting reviewable, and drift back to "public" visible.
resource "aws_s3_bucket_public_access_block" "uploads" {
  bucket = aws_s3_bucket.uploads.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
