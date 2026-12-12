package hipaa.s3_versioning_test

import rego.v1

import data.hipaa.s3_versioning

bucket := {"address": "aws_s3_bucket.uploads", "mode": "managed", "type": "aws_s3_bucket", "expressions": {}}

versioning(status) := {
	"address": "aws_s3_bucket_versioning.uploads",
	"mode": "managed",
	"type": "aws_s3_bucket_versioning",
	"expressions": {
		"bucket": {"references": ["aws_s3_bucket.uploads.id", "aws_s3_bucket.uploads"]},
		"versioning_configuration": [{"status": {"constant_value": status}}],
	},
}

plan(rs) := {"configuration": {"root_module": {"resources": rs}}}

test_versioned_bucket_passes if {
	count(s3_versioning.deny) == 0 with input as plan([bucket, versioning("Enabled")])
}

test_bucket_without_versioning_fails if {
	some msg in s3_versioning.deny with input as plan([bucket])
	contains(msg, "164.308(a)(7)")
	contains(msg, "GAP-04")
}

test_suspended_versioning_fails if {
	count(s3_versioning.deny) == 1 with input as plan([bucket, versioning("Suspended")])
}
