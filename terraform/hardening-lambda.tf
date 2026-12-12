######################################################################
# Hardening for the intake Lambda: private network path, failure
# handling, and its own encrypted log group.
# The function and its IAM role stay in main.tf (changed in place).
######################################################################

# --- GAP-05 · HIPAA 164.312(e)(1) Transmission Security ---------------
# The Lambda runs in the starter's private subnets. They have no route to
# the internet (no NAT gateway), so PHI only travels to S3 and DynamoDB
# through VPC gateway endpoints, inside the AWS network. Gateway endpoints
# for S3 and DynamoDB are free.

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id

  tags = { Name = "${local.name_prefix}-private-rt" }
}

resource "aws_route_table_association" "private" {
  count          = 2
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.aws_region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]

  tags = { Name = "${local.name_prefix}-s3-endpoint" }
}

resource "aws_vpc_endpoint" "dynamodb" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.aws_region}.dynamodb"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]

  tags = { Name = "${local.name_prefix}-dynamodb-endpoint" }
}

# No inbound rules. Outbound only HTTPS, and only to the S3 and DynamoDB
# endpoints (their AWS-managed prefix lists), not 0.0.0.0/0.
resource "aws_security_group" "lambda" {
  name        = "${local.name_prefix}-lambda-${local.suffix}"
  description = "Intake Lambda: no inbound; HTTPS out to S3 and DynamoDB endpoints only"
  vpc_id      = aws_vpc.main.id

  tags = { Name = "${local.name_prefix}-lambda-sg" }
}

resource "aws_vpc_security_group_egress_rule" "lambda_to_s3" {
  security_group_id = aws_security_group.lambda.id
  description       = "HTTPS to S3 via the gateway endpoint"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
}

resource "aws_vpc_security_group_egress_rule" "lambda_to_dynamodb" {
  security_group_id = aws_security_group.lambda.id
  description       = "HTTPS to DynamoDB via the gateway endpoint"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  prefix_list_id    = aws_vpc_endpoint.dynamodb.prefix_list_id
}

# --- GAP-06 · HIPAA 164.308(a)(1) Security Management -----------------
# Dead-letter queue for failed asynchronous invocations, encrypted with
# Acme's key. Note for the write-up: API Gateway invokes the function
# synchronously, so request errors go back to the caller; the DLQ catches
# failures of any asynchronous invocation (retries, future event sources).
resource "aws_sqs_queue" "intake_dlq" {
  name                              = "${local.name_prefix}-dlq-${local.suffix}"
  kms_master_key_id                 = aws_kms_key.phi.arn
  kms_data_key_reuse_period_seconds = 300
  message_retention_seconds         = 1209600 # 14 days, the SQS maximum
}

# --- HIPAA 164.312(b) Audit Controls -----------------------------------
# Declare the function's log group ourselves, so it is encrypted with
# Acme's key and has a retention period (Lambda would otherwise create it
# unencrypted, with logs kept forever).
resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${local.name_prefix}-handler-${local.suffix}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.phi.arn
}
