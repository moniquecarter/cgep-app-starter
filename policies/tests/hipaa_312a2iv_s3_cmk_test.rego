package hipaa.s3_cmk_test

import rego.v1

import data.hipaa.s3_cmk

bucket := {"address": "aws_s3_bucket.uploads", "mode": "managed", "type": "aws_s3_bucket", "expressions": {}}

sse(algorithm, key) := {
	"address": "aws_s3_bucket_server_side_encryption_configuration.uploads",
	"mode": "managed",
	"type": "aws_s3_bucket_server_side_encryption_configuration",
	"expressions": {
		"bucket": {"references": ["aws_s3_bucket.uploads.id", "aws_s3_bucket.uploads"]},
		"rule": [{"apply_server_side_encryption_by_default": [object.union(
			{"sse_algorithm": {"constant_value": algorithm}},
			key,
		)]}],
	},
}

cmk := {"kms_master_key_id": {"references": ["aws_kms_key.phi.arn", "aws_kms_key.phi"]}}

plan(rs) := {"configuration": {"root_module": {"resources": rs}}}

test_cmk_encrypted_bucket_passes if {
	count(s3_cmk.deny) == 0 with input as plan([bucket, sse("aws:kms", cmk)])
}

test_bucket_without_encryption_fails if {
	some msg in s3_cmk.deny with input as plan([bucket])
	contains(msg, "164.312(a)(2)(iv)")
	contains(msg, "aws_s3_bucket.uploads")
}

test_aws_managed_aes256_fails if {
	count(s3_cmk.deny) == 1 with input as plan([bucket, sse("AES256", {})])
}

test_kms_without_key_fails if {
	count(s3_cmk.deny) == 1 with input as plan([bucket, sse("aws:kms", {})])
}
