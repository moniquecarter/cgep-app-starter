package hipaa.lambda_in_vpc_test

import rego.v1

import data.hipaa.lambda_in_vpc

fn(expressions) := {"address": "aws_lambda_function.intake", "mode": "managed", "type": "aws_lambda_function", "expressions": expressions}

plan(rs) := {"configuration": {"root_module": {"resources": rs}}}

test_lambda_in_vpc_passes if {
	f := fn({"vpc_config": [{
		"subnet_ids": {"references": ["aws_subnet.private"]},
		"security_group_ids": {"references": ["aws_security_group.lambda.id", "aws_security_group.lambda"]},
	}]})
	count(lambda_in_vpc.deny) == 0 with input as plan([f])
}

test_lambda_without_vpc_config_fails if {
	some msg in lambda_in_vpc.deny with input as plan([fn({})])
	contains(msg, "164.312(e)(1)")
	contains(msg, "GAP-05")
}

test_lambda_with_empty_subnets_fails if {
	f := fn({"vpc_config": [{
		"subnet_ids": {"constant_value": []},
		"security_group_ids": {"references": ["aws_security_group.lambda.id"]},
	}]})
	count(lambda_in_vpc.deny) == 1 with input as plan([f])
}
