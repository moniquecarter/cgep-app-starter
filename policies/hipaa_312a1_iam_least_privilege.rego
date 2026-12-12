# METADATA
# title: HIPAA 164.312(a)(1) - IAM permissions use no wildcard actions
# description: >-
#   Identity policies (aws_iam_role_policy, aws_iam_policy, aws_iam_user_policy,
#   aws_iam_group_policy) may not Allow wildcard actions such as s3:* or
#   dynamodb:*, nor use NotAction. Actions are read from the aws_iam_policy_document
#   the policy uses, or from the planned policy JSON. If neither can be read, the
#   policy fails: the gate fails closed. Broad AWS-managed policies (*FullAccess,
#   AdministratorAccess) may not be attached. Closes GAP-07.
# custom:
#   framework: hipaa-security-rule
#   control_id: "164.312(a)(1)"
#   gap: GAP-07
#   severity: high
#   remediation: >-
#     Grant only the exact actions the code calls (for the intake Lambda:
#     dynamodb:PutItem, s3:PutObject, sqs:SendMessage, kms:GenerateDataKey,
#     kms:Decrypt), written as an aws_iam_policy_document.
package hipaa.iam_least_privilege

import rego.v1

resources := object.get(input, ["configuration", "root_module", "resources"], [])

changes := object.get(input, "resource_changes", [])

identity_policy_types := {
	"aws_iam_role_policy",
	"aws_iam_policy",
	"aws_iam_user_policy",
	"aws_iam_group_policy",
}

identity_policies contains pol if {
	some pol in resources
	pol.mode == "managed"
	identity_policy_types[pol.type]
}

# --- Wildcard or NotAction in an Allow statement -------------------------

deny contains msg if {
	some pol in identity_policies
	some action in allowed_actions(pol)
	contains(action, "*")
	msg := sprintf(
		"[HIPAA 164.312(a)(1)] %s allows wildcard action %q (GAP-07). Remediation: list only the exact actions the code calls.",
		[pol.address, action],
	)
}

deny contains msg if {
	some pol in identity_policies
	uses_not_action(pol)
	msg := sprintf(
		"[HIPAA 164.312(a)(1)] %s uses NotAction in an Allow statement (GAP-07). Remediation: list only the exact actions the code calls.",
		[pol.address],
	)
}

# --- Cannot be verified: fail closed --------------------------------------

deny contains msg if {
	some pol in identity_policies
	not verifiable(pol)
	msg := sprintf(
		"[HIPAA 164.312(a)(1)] %s: actions cannot be verified at plan time (GAP-07). Remediation: write the policy as an aws_iam_policy_document with constant actions.",
		[pol.address],
	)
}

# --- Broad AWS-managed policies -------------------------------------------

deny contains msg if {
	some att in resources
	att.mode == "managed"
	att.type in {"aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment"}
	arn := att.expressions.policy_arn.constant_value
	broad_managed_policy(arn)
	msg := sprintf(
		"[HIPAA 164.312(a)(1)] %s attaches broad managed policy %s (GAP-07). Remediation: use a scoped inline policy instead.",
		[att.address, arn],
	)
}

broad_managed_policy(arn) if endswith(arn, "/AdministratorAccess")

broad_managed_policy(arn) if endswith(arn, "FullAccess")

# --- Where the statements come from ---------------------------------------

doc_for(pol) := doc if {
	some ref in pol.expressions.policy.references
	some doc in resources
	doc.mode == "data"
	doc.type == "aws_iam_policy_document"
	startswith(ref, concat("", [doc.address, "."]))
}

planned_json(pol) := json.unmarshal(rc.change.after.policy) if {
	some rc in changes
	rc.address == pol.address
	is_string(rc.change.after.policy)
}

verifiable(pol) if {
	doc := doc_for(pol)
	every st in doc.expressions.statement {
		doc_statement_readable(st)
	}
}

verifiable(pol) if {
	not doc_for(pol)
	planned_json(pol)
}

# A document statement is readable when its actions are constants (or it has none).
doc_statement_readable(st) if is_array(st.actions.constant_value)

doc_statement_readable(st) if not st.actions

# Allowed actions: from the document when there is one, else from the planned JSON.
allowed_actions(pol) := doc_actions(pol) if doc_for(pol)

allowed_actions(pol) := json_actions(pol) if {
	not doc_for(pol)
	planned_json(pol)
}

# Effect defaults to Allow in an aws_iam_policy_document.
doc_actions(pol) := {a |
	doc := doc_for(pol)
	some st in doc.expressions.statement
	object.get(st, ["effect", "constant_value"], "Allow") == "Allow"
	some a in st.actions.constant_value
}

json_actions(pol) := {a |
	doc := planned_json(pol)
	some st in as_array(doc.Statement)
	st.Effect == "Allow"
	some a in as_array(st.Action)
}

uses_not_action(pol) if {
	doc := doc_for(pol)
	some st in doc.expressions.statement
	object.get(st, ["effect", "constant_value"], "Allow") == "Allow"
	st.not_actions
}

uses_not_action(pol) if {
	not doc_for(pol)
	doc := planned_json(pol)
	some st in as_array(doc.Statement)
	st.Effect == "Allow"
	st.NotAction
}

as_array(x) := x if is_array(x)

as_array(x) := [x] if not is_array(x)
