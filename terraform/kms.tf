######################################################################
# Customer-managed KMS key for PHI at rest.
#
# HIPAA 164.312(a)(2)(iv) Encryption and decryption.
# Closes GAP-01 (S3 uploads) and GAP-02 (DynamoDB) once both use it.
# Prowler: AWS-0132 (S3 CMK), AWS-0025 (DynamoDB CMK).
#
# Why a CMK and not the AWS-managed default: with a CMK, Acme controls who
# can use the key (key policy), can disable it, and every use is logged in
# CloudTrail. AWS-owned and AWS-managed keys give none of that.
######################################################################

data "aws_caller_identity" "current" {}

resource "aws_kms_key" "phi" {
  description             = "Acme Health intake: customer-managed key for PHI at rest"
  enable_key_rotation     = true # yearly automatic rotation
  deletion_window_in_days = 7    # sandbox; use 30 in production

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Standard root statement: lets IAM policies in this account grant use
        # of the key. Without it, nobody (not even admins) could manage the key.
        Sid       = "EnableIAMPolicies"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        # CloudWatch Logs encrypts the API access logs and VPC flow logs with
        # this key (GAP-08, AWS-0178). Limited to log groups in this account.
        Sid       = "AllowCloudWatchLogs"
        Effect    = "Allow"
        Principal = { Service = "logs.${var.aws_region}.amazonaws.com" }
        Action = [
          "kms:Encrypt*",
          "kms:Decrypt*",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:Describe*"
        ]
        Resource = "*"
        Condition = {
          ArnLike = {
            "kms:EncryptionContext:aws:logs:arn" = "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:*"
          }
        }
      },
      {
        # CloudTrail encrypts the audit log files with this key
        # (hardening-cloudtrail.tf). Limited to Acme's own trail.
        Sid       = "AllowCloudTrailEncrypt"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "kms:GenerateDataKey*"
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:SourceArn" = local.trail_arn }
          StringLike = {
            "kms:EncryptionContext:aws:cloudtrail:arn" = "arn:aws:cloudtrail:*:${data.aws_caller_identity.current.account_id}:trail/*"
          }
        }
      },
      {
        # EventBridge publishes tripwire alerts to the CMK-encrypted SNS topic
        # (detection.tf). Limited to that one rule.
        Sid       = "AllowTripwireToEncryptedTopic"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = ["kms:GenerateDataKey*", "kms:Decrypt"]
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:SourceArn" = local.tripwire_rule_arn }
        }
      },
      {
        Sid       = "AllowCloudTrailDescribeKey"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "kms:DescribeKey"
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:SourceArn" = local.trail_arn }
        }
      }
    ]
  })
}

resource "aws_kms_alias" "phi" {
  name          = "alias/${local.name_prefix}-phi"
  target_key_id = aws_kms_key.phi.key_id
}
