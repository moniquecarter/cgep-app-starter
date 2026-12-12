# METADATA
# title: HIPAA 164.312(e)(1) - S3 buckets refuse requests without TLS
# description: >-
#   Every aws_s3_bucket needs an aws_s3_bucket_policy with a Deny statement on
#   aws:SecureTransport = false. The statement is read from the
#   aws_iam_policy_document the policy uses, or from the planned policy JSON.
#   If neither can be read, the bucket fails: the gate fails closed. Closes GAP-03.
# custom:
#   framework: hipaa-security-rule
#   control_id: "164.312(e)(1)"
#   gap: GAP-03
#   severity: high
#   remediation: >-
#     Add an aws_s3_bucket_policy for the bucket whose aws_iam_policy_document has a
#     Deny statement on s3:* with condition Bool aws:SecureTransport = ["false"].
package hipaa.s3_tls_only

import rego.v1

resources := object.get(input, ["configuration", "root_module", "resources"], [])

changes := object.get(input, "resource_changes", [])

deny contains msg if {
	some bucket in resources
	bucket.mode == "managed"
	bucket.type == "aws_s3_bucket"
	not tls_only(bucket.address)
	msg := sprintf(
		"[HIPAA 164.312(e)(1)] %s has no verifiable TLS-only bucket policy (GAP-03). Remediation: add an aws_s3_bucket_policy built from an aws_iam_policy_document with a Deny on aws:SecureTransport = false.",
		[bucket.address],
	)
}

tls_only(addr) if {
	some pol in resources
	pol.type == "aws_s3_bucket_policy"
	refers_to(pol.expressions.bucket, addr)
	policy_denies_insecure(pol)
}

# Read the statements from the aws_iam_policy_document the policy points at.
policy_denies_insecure(pol) if {
	some ref in pol.expressions.policy.references
	some doc in resources
	doc.mode == "data"
	doc.type == "aws_iam_policy_document"
	startswith(ref, concat("", [doc.address, "."]))
	some st in doc.expressions.statement
	st.effect.constant_value == "Deny"
	some c in st.condition
	c.test.constant_value == "Bool"
	c.variable.constant_value == "aws:SecureTransport"
	c.values.constant_value == ["false"]
}

# Or from the planned policy JSON, when it is already known.
policy_denies_insecure(pol) if {
	some rc in changes
	rc.address == pol.address
	is_string(rc.change.after.policy)
	doc := json.unmarshal(rc.change.after.policy)
	some st in doc.Statement
	st.Effect == "Deny"
	secure_transport_false(st.Condition.Bool["aws:SecureTransport"])
}

secure_transport_false(v) if v == "false"

secure_transport_false(v) if v == ["false"]

refers_to(expr, addr) if {
	some ref in expr.references
	ref == addr
}

refers_to(expr, addr) if {
	some ref in expr.references
	startswith(ref, concat("", [addr, "."]))
}
