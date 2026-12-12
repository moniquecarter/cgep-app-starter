# METADATA
# title: HIPAA 164.312(e)(1) - Lambda functions run inside the VPC
# description: >-
#   Every aws_lambda_function needs a vpc_config with subnet_ids and
#   security_group_ids, so PHI moves over private network paths (VPC endpoints),
#   not the public internet. Closes GAP-05.
# custom:
#   framework: hipaa-security-rule
#   control_id: "164.312(e)(1)"
#   gap: GAP-05
#   severity: high
#   remediation: >-
#     Add vpc_config { subnet_ids = aws_subnet.private[*].id,
#     security_group_ids = [aws_security_group.lambda.id] } to the function.
package hipaa.lambda_in_vpc

import rego.v1

resources := object.get(input, ["configuration", "root_module", "resources"], [])

deny contains msg if {
	some fn in resources
	fn.mode == "managed"
	fn.type == "aws_lambda_function"
	not in_vpc(fn)
	msg := sprintf(
		"[HIPAA 164.312(e)(1)] %s does not run inside the VPC (GAP-05). Remediation: add vpc_config with the private subnet_ids and the Lambda security group.",
		[fn.address],
	)
}

in_vpc(fn) if {
	some v in fn.expressions.vpc_config
	has_value(v.subnet_ids)
	has_value(v.security_group_ids)
}

has_value(expr) if count(object.get(expr, "references", [])) > 0

has_value(expr) if {
	v := object.get(expr, "constant_value", [])
	count(v) > 0
}
