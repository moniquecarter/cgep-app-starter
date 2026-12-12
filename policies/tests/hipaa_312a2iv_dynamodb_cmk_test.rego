package hipaa.dynamodb_cmk_test

import rego.v1

import data.hipaa.dynamodb_cmk

table(expressions) := {"address": "aws_dynamodb_table.intake", "mode": "managed", "type": "aws_dynamodb_table", "expressions": expressions}

plan(rs) := {"configuration": {"root_module": {"resources": rs}}}

test_cmk_encrypted_table_passes if {
	t := table({"server_side_encryption": [{
		"enabled": {"constant_value": true},
		"kms_key_arn": {"references": ["aws_kms_key.phi.arn", "aws_kms_key.phi"]},
	}]})
	count(dynamodb_cmk.deny) == 0 with input as plan([t])
}

test_table_without_sse_block_fails if {
	some msg in dynamodb_cmk.deny with input as plan([table({})])
	contains(msg, "164.312(a)(2)(iv)")
	contains(msg, "GAP-02")
}

test_sse_enabled_without_cmk_fails if {
	t := table({"server_side_encryption": [{"enabled": {"constant_value": true}}]})
	count(dynamodb_cmk.deny) == 1 with input as plan([t])
}
