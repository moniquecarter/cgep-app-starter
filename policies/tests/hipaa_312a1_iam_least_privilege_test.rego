package hipaa.iam_least_privilege_test

import rego.v1

import data.hipaa.iam_least_privilege as iam

role_policy(policy_expr) := {
	"address": "aws_iam_role_policy.lambda_inline",
	"mode": "managed",
	"type": "aws_iam_role_policy",
	"expressions": {"policy": policy_expr},
}

from_doc := {"references": ["data.aws_iam_policy_document.lambda_inline.json", "data.aws_iam_policy_document.lambda_inline"]}

doc(actions) := {
	"address": "data.aws_iam_policy_document.lambda_inline",
	"mode": "data",
	"type": "aws_iam_policy_document",
	"expressions": {"statement": [{"actions": {"constant_value": actions}}]},
}

plan(rs) := {"configuration": {"root_module": {"resources": rs}}}

test_exact_actions_pass if {
	count(iam.deny) == 0 with input as plan([role_policy(from_doc), doc(["dynamodb:PutItem", "s3:PutObject"])])
}

test_wildcard_in_document_fails if {
	some msg in iam.deny with input as plan([role_policy(from_doc), doc(["dynamodb:*", "s3:PutObject"])])
	contains(msg, "164.312(a)(1)")
	contains(msg, "dynamodb:*")
}

test_wildcard_in_known_json_fails if {
	# The starter's jsonencode() policy, once its resources exist and the JSON is known.
	known := json.marshal({"Statement": [{"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"}]})
	inp := object.union(
		plan([role_policy({"references": ["aws_s3_bucket.uploads.arn"]})]),
		{"resource_changes": [{"address": "aws_iam_role_policy.lambda_inline", "change": {"after": {"policy": known}}}]},
	)
	some msg in iam.deny with input as inp
	contains(msg, "s3:*")
}

test_unreadable_policy_fails_closed if {
	# The starter's jsonencode() policy on a fresh plan: content unknown.
	some msg in iam.deny with input as plan([role_policy({"references": ["aws_dynamodb_table.intake.arn"]})])
	contains(msg, "cannot be verified")
}

test_not_action_fails if {
	d := {
		"address": "data.aws_iam_policy_document.lambda_inline",
		"mode": "data",
		"type": "aws_iam_policy_document",
		"expressions": {"statement": [{"not_actions": {"constant_value": ["iam:*"]}}]},
	}
	some msg in iam.deny with input as plan([role_policy(from_doc), d])
	contains(msg, "NotAction")
}

test_full_access_attachment_fails if {
	att := {
		"address": "aws_iam_role_policy_attachment.lambda_s3",
		"mode": "managed",
		"type": "aws_iam_role_policy_attachment",
		"expressions": {"policy_arn": {"constant_value": "arn:aws:iam::aws:policy/AmazonS3FullAccess"}},
	}
	count(iam.deny) == 1 with input as plan([att])
}

test_scoped_managed_attachment_passes if {
	att := {
		"address": "aws_iam_role_policy_attachment.lambda_basic",
		"mode": "managed",
		"type": "aws_iam_role_policy_attachment",
		"expressions": {"policy_arn": {"constant_value": "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"}},
	}
	count(iam.deny) == 0 with input as plan([att])
}
