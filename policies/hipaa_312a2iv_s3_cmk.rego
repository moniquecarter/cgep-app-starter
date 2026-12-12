# METADATA
# title: HIPAA 164.312(a)(2)(iv) - S3 buckets encrypted with a customer-managed KMS key
# description: >-
#   Every aws_s3_bucket needs an aws_s3_bucket_server_side_encryption_configuration
#   that references it, uses sse_algorithm "aws:kms" and names a KMS key. Closes GAP-01.
# custom:
#   framework: hipaa-security-rule
#   control_id: "164.312(a)(2)(iv)"
#   gap: GAP-01
#   severity: high
#   remediation: >-
#     Add aws_s3_bucket_server_side_encryption_configuration for the bucket with
#     sse_algorithm = "aws:kms" and kms_master_key_id = aws_kms_key.phi.arn.
package hipaa.s3_cmk

import rego.v1

resources := object.get(input, ["configuration", "root_module", "resources"], [])

deny contains msg if {
	some bucket in resources
	bucket.mode == "managed"
	bucket.type == "aws_s3_bucket"
	not encrypted_with_cmk(bucket.address)
	msg := sprintf(
		"[HIPAA 164.312(a)(2)(iv)] %s is not encrypted with a customer-managed KMS key (GAP-01). Remediation: add aws_s3_bucket_server_side_encryption_configuration with sse_algorithm = \"aws:kms\" and kms_master_key_id = aws_kms_key.phi.arn.",
		[bucket.address],
	)
}

encrypted_with_cmk(addr) if {
	some sse in resources
	sse.type == "aws_s3_bucket_server_side_encryption_configuration"
	refers_to(sse.expressions.bucket, addr)
	some rule in sse.expressions.rule
	some d in rule.apply_server_side_encryption_by_default
	d.sse_algorithm.constant_value == "aws:kms"
	has_value(d.kms_master_key_id)
}

refers_to(expr, addr) if {
	some ref in expr.references
	ref == addr
}

refers_to(expr, addr) if {
	some ref in expr.references
	startswith(ref, concat("", [addr, "."]))
}

has_value(expr) if count(object.get(expr, "references", [])) > 0

has_value(expr) if object.get(expr, "constant_value", "") != ""
