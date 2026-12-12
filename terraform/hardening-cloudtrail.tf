######################################################################
# CloudTrail: the account's audit log.
#
# HIPAA 164.312(b) Audit Controls; 164.308(a)(1)(ii)(D) Information
# system activity review.
# Management events: every API call that changes AWS resources, in every
# region. Data events: every read and write of objects in the uploads
# bucket, with the caller's identity. This is how Acme answers "who
# accessed this patient's upload?" (S3 access logging, Prowler AWS-0089,
# is covered by these data events instead; see RISK-ACCEPTANCES.md.)
######################################################################

locals {
  # Built from strings, not from the trail resource, because the KMS key
  # policy needs the ARN before the trail exists (avoids a dependency cycle).
  trail_name = "${local.name_prefix}-trail"
  trail_arn  = "arn:aws:cloudtrail:${var.aws_region}:${data.aws_caller_identity.current.account_id}:trail/${local.trail_name}"
}

resource "aws_cloudtrail" "main" {
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.trail.id
  is_multi_region_trail         = true                # Prowler AWS-0014
  include_global_service_events = true                # IAM, STS and other global services
  enable_log_file_validation    = true                # Prowler AWS-0016: tamper-evident digest files
  kms_key_id                    = aws_kms_key.phi.arn # Prowler AWS-0015

  # Prowler AWS-0162: also send events to CloudWatch Logs, so they can be
  # searched and alerted on, not only archived.
  cloud_watch_logs_group_arn = "${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn  = aws_iam_role.trail_to_cloudwatch.arn

  event_selector {
    read_write_type           = "All"
    include_management_events = true

    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.uploads.arn}/", "${aws_s3_bucket.vault.arn}/"]
    }
  }

  depends_on = [aws_s3_bucket_policy.trail]
}

# --- Trail bucket, hardened like the uploads bucket -------------------

# Accepted: RA-003 (RISK-ACCEPTANCES.md). Logging the log bucket only moves
# the gap to another bucket; log file validation makes tampering detectable.
# Expires = review date.
#trivy:ignore:AWS-0089:exp:2027-03-12
#trivy:ignore:AWS-0163:exp:2027-03-12
resource "aws_s3_bucket" "trail" {
  bucket = "${local.name_prefix}-trail-${local.suffix}"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail" {
  bucket = aws_s3_bucket.trail.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.phi.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "trail" {
  bucket = aws_s3_bucket.trail.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket = aws_s3_bucket.trail.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Only Acme's trail may write here, only under AWSLogs/<account>/, and
# nobody may use the bucket without TLS.
resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail.arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"  = "bucket-owner-full-control"
            "aws:SourceArn" = local.trail_arn
          }
        }
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.trail.arn, "${aws_s3_bucket.trail.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      }
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.trail]
}

# --- CloudWatch Logs delivery -----------------------------------------

resource "aws_cloudwatch_log_group" "trail" {
  name              = "/aws/cloudtrail/${local.trail_name}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.phi.arn
}

resource "aws_iam_role" "trail_to_cloudwatch" {
  name = "${local.name_prefix}-trail-cw-${local.suffix}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
      }
    }]
  })
}

resource "aws_iam_role_policy" "trail_to_cloudwatch" {
  name = "write-trail-logs"
  role = aws_iam_role.trail_to_cloudwatch.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.trail.arn}:*"
    }]
  })
}
