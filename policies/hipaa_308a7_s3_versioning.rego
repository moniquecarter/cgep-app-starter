# METADATA
# title: HIPAA 164.308(a)(7) - S3 buckets keep prior versions
# description: >-
#   Every aws_s3_bucket needs an aws_s3_bucket_versioning that references it with
#   status = "Enabled", so an overwritten or deleted object can be recovered.
#   Closes GAP-04.
# custom:
#   framework: hipaa-security-rule
#   control_id: "164.308(a)(7)"
#   gap: GAP-04
#   severity: medium
#   remediation: >-
#     Add aws_s3_bucket_versioning for the bucket with
#     versioning_configuration { status = "Enabled" }.
package hipaa.s3_versioning

import rego.v1

resources := object.get(input, ["configuration", "root_module", "resources"], [])

deny contains msg if {
	some bucket in resources
	bucket.mode == "managed"
	bucket.type == "aws_s3_bucket"
	not versioned(bucket.address)
	msg := sprintf(
		"[HIPAA 164.308(a)(7)] %s has no versioning (GAP-04). Remediation: add aws_s3_bucket_versioning with versioning_configuration { status = \"Enabled\" }.",
		[bucket.address],
	)
}

versioned(addr) if {
	some v in resources
	v.type == "aws_s3_bucket_versioning"
	refers_to(v.expressions.bucket, addr)
	some cfg in v.expressions.versioning_configuration
	cfg.status.constant_value == "Enabled"
}

refers_to(expr, addr) if {
	some ref in expr.references
	ref == addr
}

refers_to(expr, addr) if {
	some ref in expr.references
	startswith(ref, concat("", [addr, "."]))
}
