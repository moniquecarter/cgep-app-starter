package hipaa.s3_tls_only_test

import rego.v1

import data.hipaa.s3_tls_only

bucket := {"address": "aws_s3_bucket.uploads", "mode": "managed", "type": "aws_s3_bucket", "expressions": {}}

bucket_policy(policy_expr) := {
	"address": "aws_s3_bucket_policy.uploads",
	"mode": "managed",
	"type": "aws_s3_bucket_policy",
	"expressions": {
		"bucket": {"references": ["aws_s3_bucket.uploads.id", "aws_s3_bucket.uploads"]},
		"policy": policy_expr,
	},
}

from_doc := {"references": ["data.aws_iam_policy_document.uploads.json", "data.aws_iam_policy_document.uploads"]}

doc(effect, variable) := {
	"address": "data.aws_iam_policy_document.uploads",
	"mode": "data",
	"type": "aws_iam_policy_document",
	"expressions": {"statement": [{
		"effect": {"constant_value": effect},
		"actions": {"constant_value": ["s3:*"]},
		"condition": [{
			"test": {"constant_value": "Bool"},
			"variable": {"constant_value": variable},
			"values": {"constant_value": ["false"]},
		}],
	}]},
}

plan(rs) := {"configuration": {"root_module": {"resources": rs}}}

test_tls_deny_in_document_passes if {
	count(s3_tls_only.deny) == 0 with input as plan([bucket, bucket_policy(from_doc), doc("Deny", "aws:SecureTransport")])
}

test_tls_deny_in_known_json_passes if {
	known := json.marshal({"Statement": [{"Effect": "Deny", "Action": "s3:*", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]})
	inp := object.union(
		plan([bucket, bucket_policy({"references": ["aws_s3_bucket.uploads.arn"]})]),
		{"resource_changes": [{"address": "aws_s3_bucket_policy.uploads", "change": {"after": {"policy": known}}}]},
	)
	count(s3_tls_only.deny) == 0 with input as inp
}

test_bucket_without_policy_fails if {
	some msg in s3_tls_only.deny with input as plan([bucket])
	contains(msg, "164.312(e)(1)")
	contains(msg, "GAP-03")
}

test_policy_without_tls_statement_fails if {
	count(s3_tls_only.deny) == 1 with input as plan([bucket, bucket_policy(from_doc), doc("Deny", "aws:SourceArn")])
}

test_unreadable_policy_fails_closed if {
	# jsonencode() referencing a bucket that does not exist yet: content unknown.
	count(s3_tls_only.deny) == 1 with input as plan([bucket, bucket_policy({"references": ["aws_s3_bucket.uploads.arn"]})])
}
