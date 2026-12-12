######################################################################
# Active detection: HIPAA tripwire (EventBridge -> SNS -> email).
#
# CloudTrail records every API call; this rule acts on the ones that weaken a
# PHI or audit control, when they are made OUTSIDE the governed pipeline:
#   - S3 (uploads, evidence vault, CloudTrail bucket, state bucket): encryption,
#     bucket policy, ACL, public-access block, versioning, Object Lock changes
#   - KMS (the PHI key): disable, schedule deletion, key policy, rotation off
#   - CloudTrail (Acme's trail): stop, delete, update, change what it records
#
# Changes made by the deploy role are excluded on purpose: they already passed
# the HIPAA policy gate and are signed into the evidence vault. Anything else
# touching these controls is drift or tampering, and an alert reaches a human
# within about a minute.
#
# HIPAA 164.308(a)(1)(ii)(D) Information system activity review,
#       164.312(b) Audit controls · NIST 800-53 SI-4, AU-6, IR-4
######################################################################

variable "alert_email" {
  type        = string
  description = "Where tripwire alerts go. Passed from a GitHub secret (TF_VAR_alert_email); never committed. Empty = topic without a subscription."
  default     = ""
  sensitive   = true
}

locals {
  tripwire_rule_name = "${local.name_prefix}-hipaa-tripwire"
  tripwire_rule_arn  = "arn:aws:events:${var.aws_region}:${data.aws_caller_identity.current.account_id}:rule/${local.tripwire_rule_name}"
  deploy_role_prefix = "arn:aws:sts::${data.aws_caller_identity.current.account_id}:assumed-role/${local.name_prefix}-gh-apply/"

  protected_buckets = [
    aws_s3_bucket.uploads.id,
    aws_s3_bucket.vault.id,
    aws_s3_bucket.trail.id,
    var.state_bucket,
  ]
}

resource "aws_sns_topic" "security_alerts" {
  name              = "${local.name_prefix}-security-alerts"
  kms_master_key_id = aws_kms_key.phi.arn
}

data "aws_iam_policy_document" "security_alerts" {
  statement {
    sid       = "EventBridgeTripwireOnly"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.security_alerts.arn]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [local.tripwire_rule_arn]
    }
  }
}

resource "aws_sns_topic_policy" "security_alerts" {
  arn    = aws_sns_topic.security_alerts.arn
  policy = data.aws_iam_policy_document.security_alerts.json
}

resource "aws_sns_topic_subscription" "security_alerts_email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_event_rule" "hipaa_tripwire" {
  name        = local.tripwire_rule_name
  description = "HIPAA tripwire: PHI or audit controls weakened outside the governed pipeline"

  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      userIdentity = { arn = [{ "anything-but" = { prefix = local.deploy_role_prefix } }] }
      "$or" = [
        {
          eventSource = ["s3.amazonaws.com"]
          eventName = [
            "DeleteBucketEncryption", "PutBucketEncryption",
            "PutBucketPolicy", "DeleteBucketPolicy", "PutBucketAcl",
            "PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock",
            "PutBucketVersioning", "PutObjectLockConfiguration",
          ]
          requestParameters = { bucketName = local.protected_buckets }
        },
        {
          eventSource = ["kms.amazonaws.com"]
          eventName   = ["DisableKey", "ScheduleKeyDeletion", "PutKeyPolicy", "DisableKeyRotation"]
          resources   = { ARN = [aws_kms_key.phi.arn] }
        },
        {
          eventSource = ["cloudtrail.amazonaws.com"]
          eventName   = ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"]
        },
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "hipaa_tripwire_email" {
  rule = aws_cloudwatch_event_rule.hipaa_tripwire.name
  arn  = aws_sns_topic.security_alerts.arn

  input_transformer {
    input_paths = {
      event  = "$.detail.eventName"
      source = "$.detail.eventSource"
      bucket = "$.detail.requestParameters.bucketName"
      actor  = "$.detail.userIdentity.arn"
      ip     = "$.detail.sourceIPAddress"
      time   = "$.time"
    }
    input_template = "\"HIPAA tripwire: <event> (<source>) on '<bucket>' by <actor> from <ip> at <time>. This change did not come through the grc-gate pipeline. Check it against the last signed evidence run and revert through a pull request.\""
  }
}
