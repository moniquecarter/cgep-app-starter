######################################################################
# Audit logging for the network and the API.
# HIPAA 164.312(b) Audit Controls: record and examine activity in
# systems that contain PHI.
# All log groups are encrypted with Acme's key (kms.tf) and kept 365 days.
######################################################################

# GAP-08 · Prowler AWS-0001: API Gateway access logs (format in main.tf).
resource "aws_cloudwatch_log_group" "api_access" {
  name              = "/aws/apigateway/${local.name_prefix}-${local.suffix}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.phi.arn
}

# Prowler AWS-0178: VPC flow logs. Records accepted and rejected traffic
# for every network interface in the VPC, including the Lambda's.
resource "aws_cloudwatch_log_group" "vpc_flow" {
  name              = "/aws/vpc/${local.name_prefix}-flow-${local.suffix}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.phi.arn
}

resource "aws_flow_log" "vpc" {
  vpc_id               = aws_vpc.main.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = aws_cloudwatch_log_group.vpc_flow.arn
  iam_role_arn         = aws_iam_role.vpc_flow.arn
}

# The flow-log service writes to the log group through this role. The
# trust policy accepts only flow logs from this account (confused-deputy
# protection), and the role can write to this one log group only.
resource "aws_iam_role" "vpc_flow" {
  name = "${local.name_prefix}-vpc-flow-${local.suffix}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
      }
    }]
  })
}

# Written as an aws_iam_policy_document so the actions are constants in the
# plan, even before the referenced resources exist. The OPA least-privilege
# policy (policies/hipaa_312a1_iam_least_privilege.rego) reads them there.
data "aws_iam_policy_document" "vpc_flow" {
  statement {
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogStreams",
    ]
    resources = ["${aws_cloudwatch_log_group.vpc_flow.arn}:*"]
  }
}

resource "aws_iam_role_policy" "vpc_flow" {
  name   = "write-flow-logs"
  role   = aws_iam_role.vpc_flow.id
  policy = data.aws_iam_policy_document.vpc_flow.json
}
