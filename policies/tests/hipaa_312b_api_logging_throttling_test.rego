package hipaa.api_logging_throttling_test

import rego.v1

import data.hipaa.api_logging_throttling as api

stage(expressions) := {"address": "aws_apigatewayv2_stage.default", "mode": "managed", "type": "aws_apigatewayv2_stage", "expressions": expressions}

logs := {"access_log_settings": [{"destination_arn": {"references": ["aws_cloudwatch_log_group.api_access.arn"]}}]}

throttling := {"default_route_settings": [{
	"throttling_rate_limit": {"constant_value": 10},
	"throttling_burst_limit": {"constant_value": 20},
}]}

plan(rs) := {"configuration": {"root_module": {"resources": rs}}}

test_logged_and_throttled_stage_passes if {
	count(api.deny) == 0 with input as plan([stage(object.union(logs, throttling))])
}

test_starter_stage_fails_twice if {
	denies := api.deny with input as plan([stage({})])
	count(denies) == 2
	some msg in denies
	contains(msg, "164.312(b)")
}

test_no_access_logs_fails if {
	some msg in api.deny with input as plan([stage(throttling)])
	contains(msg, "no access logging")
}

test_no_throttling_fails if {
	some msg in api.deny with input as plan([stage(logs)])
	contains(msg, "no throttling")
}
