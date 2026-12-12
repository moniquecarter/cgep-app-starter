# METADATA
# title: HIPAA 164.312(a)(2)(iv) - DynamoDB tables encrypted with a customer-managed KMS key
# description: >-
#   Every aws_dynamodb_table needs a server_side_encryption block with enabled = true
#   and a kms_key_arn. Without it, DynamoDB uses an AWS-owned key. Closes GAP-02.
# custom:
#   framework: hipaa-security-rule
#   control_id: "164.312(a)(2)(iv)"
#   gap: GAP-02
#   severity: high
#   remediation: >-
#     Add server_side_encryption { enabled = true, kms_key_arn = aws_kms_key.phi.arn }
#     to the table.
package hipaa.dynamodb_cmk

import rego.v1

resources := object.get(input, ["configuration", "root_module", "resources"], [])

deny contains msg if {
	some table in resources
	table.mode == "managed"
	table.type == "aws_dynamodb_table"
	not encrypted_with_cmk(table)
	msg := sprintf(
		"[HIPAA 164.312(a)(2)(iv)] %s is not encrypted with a customer-managed KMS key (GAP-02). Remediation: add server_side_encryption { enabled = true, kms_key_arn = aws_kms_key.phi.arn }.",
		[table.address],
	)
}

encrypted_with_cmk(table) if {
	some sse in table.expressions.server_side_encryption
	sse.enabled.constant_value == true
	has_value(sse.kms_key_arn)
}

has_value(expr) if count(object.get(expr, "references", [])) > 0

has_value(expr) if object.get(expr, "constant_value", "") != ""
