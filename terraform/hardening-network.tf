# Network ACL for the workload VPC (live Prowler HIPAA scan, 2026-12-12:
# ec2_networkacl_allow_ingress_any_port on this VPC's default ACL).
#
# The starter left the VPC's default network ACL at "allow everything, both
# ways". The security group on the Lambda (hardening-lambda.tf) is the main
# control; this is the second, subnet-level layer.
#
# Network ACLs are stateless: replies from the S3 and DynamoDB gateway endpoints
# arrive from AWS public IP ranges on ephemeral ports, so inbound must allow
# TCP 1024-65535 from 0.0.0.0/0. Everything else is denied. Traffic to the VPC's
# Amazon DNS resolver is not filtered by network ACLs, so no DNS rule is needed.
#
# HIPAA 164.312(e)(1) Transmission security · NIST 800-53 SC-7

resource "aws_default_network_acl" "main" {
  default_network_acl_id = aws_vpc.main.default_network_acl_id
  subnet_ids             = concat(aws_subnet.public[*].id, aws_subnet.private[*].id)

  # Replies to the Lambda's HTTPS calls (S3, DynamoDB gateway endpoints).
  ingress {
    rule_no    = 100
    action     = "allow"
    protocol   = "tcp"
    cidr_block = "0.0.0.0/0"
    from_port  = 1024
    to_port    = 65535
  }

  # The Lambda's only outbound traffic: HTTPS to the endpoints.
  egress {
    rule_no    = 100
    action     = "allow"
    protocol   = "tcp"
    cidr_block = "0.0.0.0/0"
    from_port  = 443
    to_port    = 443
  }

  tags = {
    Name = "${local.name_prefix}-nacl"
  }
}
