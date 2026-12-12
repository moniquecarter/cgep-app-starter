# METADATA
# title: HIPAA 164.312(b) - API stages log every request and are throttled
# description: >-
#   Every aws_apigatewayv2_stage needs access_log_settings with a destination, so
#   each request is recorded, and default_route_settings with throttling limits,
#   so abuse is cut off before it reaches the Lambda. Closes GAP-08.
# custom:
#   framework: hipaa-security-rule
#   control_id: "164.312(b)"
#   gap: GAP-08
#   severity: medium
#   remediation: >-
#     Add access_log_settings { destination_arn = <encrypted log group ARN>, format = ... }
#     and default_route_settings { throttling_rate_limit, throttling_burst_limit }.
package hipaa.api_logging_throttling

import rego.v1

resources := object.get(input, ["configuration", "root_module", "resources"], [])

stages contains stage if {
	some stage in resources
	stage.mode == "managed"
	stage.type == "aws_apigatewayv2_stage"
}

deny contains msg if {
	some stage in stages
	not access_logged(stage)
	msg := sprintf(
		"[HIPAA 164.312(b)] %s has no access logging (GAP-08). Remediation: add access_log_settings with destination_arn and a JSON format.",
		[stage.address],
	)
}

deny contains msg if {
	some stage in stages
	not throttled(stage)
	msg := sprintf(
		"[HIPAA 164.312(b)] %s has no throttling (GAP-08). Remediation: add default_route_settings with throttling_rate_limit and throttling_burst_limit.",
		[stage.address],
	)
}

access_logged(stage) if {
	some a in stage.expressions.access_log_settings
	has_value(a.destination_arn)
}

throttled(stage) if {
	some d in stage.expressions.default_route_settings
	has_value(d.throttling_rate_limit)
	has_value(d.throttling_burst_limit)
}

has_value(expr) if count(object.get(expr, "references", [])) > 0

has_value(expr) if {
	v := object.get(expr, "constant_value", 0)
	v != 0
}
