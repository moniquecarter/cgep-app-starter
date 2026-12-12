# GitHub Actions -> AWS without stored keys. Each workflow run gets a short-lived
# token from GitHub and exchanges it for one of the two roles below.

resource "aws_iam_openid_connect_provider" "github" {
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"]
}

data "aws_kms_alias" "phi" {
  name = "alias/${var.name_prefix}-phi" # created by terraform/kms.tf
}

data "aws_iam_policy_document" "trust_pull_request" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = local.sub_pull_request
    }
  }
}

data "aws_iam_policy_document" "trust_main" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = local.sub_main
    }
  }
}

# --- Shared: read/write state, write evidence --------------------------------

data "aws_iam_policy_document" "state_and_evidence" {
  statement {
    sid       = "ListStateBucket"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.state.arn]
  }

  statement {
    sid     = "ReadWriteStateAndLock"
    actions = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
    resources = [
      "${aws_s3_bucket.state.arn}/${local.state_key}",
      "${aws_s3_bucket.state.arn}/${local.state_key}.tflock",
    ]
  }

  statement {
    sid       = "UseStateKey"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.state.arn]
  }

  # Evidence: write new objects only. No delete, no retention bypass
  # (the vault's bucket policy denies bypass to everyone but break-glass).
  statement {
    sid       = "WriteEvidence"
    actions   = ["s3:PutObject", "s3:GetObject", "s3:GetObjectRetention", "s3:GetObjectVersion"]
    resources = ["arn:aws:s3:::${var.evidence_vault_bucket}/runs/*"]
  }

  statement {
    sid       = "EncryptEvidenceViaS3"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [data.aws_kms_alias.phi.target_key_arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${var.aws_region}.amazonaws.com"]
    }
  }
}

# --- Plan role: pull requests. Reads everything, changes nothing. ------------

resource "aws_iam_role" "plan" {
  name                 = "${var.name_prefix}-gh-plan"
  description          = "GitHub Actions on pull requests: terraform plan, policy gate, evidence upload"
  assume_role_policy   = data.aws_iam_policy_document.trust_pull_request.json
  max_session_duration = 3600
}

# ReadOnlyAccess does not include kms:Decrypt, so this role cannot read PHI
# in the uploads bucket or the DynamoDB table.
resource "aws_iam_role_policy_attachment" "plan_readonly" {
  role       = aws_iam_role.plan.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role_policy" "plan_state_and_evidence" {
  name   = "state-and-evidence"
  role   = aws_iam_role.plan.id
  policy = data.aws_iam_policy_document.state_and_evidence.json
}

# --- Apply role: pushes to main only. Deploys the workload. ------------------

resource "aws_iam_role" "apply" {
  name                 = "${var.name_prefix}-gh-apply"
  description          = "GitHub Actions on main: terraform apply, evidence upload"
  assume_role_policy   = data.aws_iam_policy_document.trust_main.json
  max_session_duration = 3600
}

# PowerUserAccess: all services except IAM and Organizations.
resource "aws_iam_role_policy_attachment" "apply_poweruser" {
  role       = aws_iam_role.apply.name
  policy_arn = "arn:aws:iam::aws:policy/PowerUserAccess"
}

# IAM only for the workload's own roles (name prefix), so the pipeline cannot
# create or change any other role, including its own.
data "aws_iam_policy_document" "apply_workload_iam" {
  statement {
    sid = "ManageWorkloadRoles"
    actions = [
      "iam:CreateRole",
      "iam:DeleteRole",
      "iam:GetRole",
      "iam:UpdateRole",
      "iam:UpdateAssumeRolePolicy",
      "iam:TagRole",
      "iam:UntagRole",
      "iam:PutRolePolicy",
      "iam:GetRolePolicy",
      "iam:DeleteRolePolicy",
      "iam:ListRolePolicies",
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:ListAttachedRolePolicies",
      "iam:ListInstanceProfilesForRole",
      "iam:PassRole",
    ]
    resources = ["arn:aws:iam::${local.account_id}:role/${var.name_prefix}-*"]
  }

  statement {
    sid       = "NeverTouchPipelineRoles"
    effect    = "Deny"
    actions   = ["iam:*"]
    resources = [aws_iam_role.plan.arn, aws_iam_role.apply.arn]
  }
}

resource "aws_iam_role_policy" "apply_workload_iam" {
  name   = "workload-iam"
  role   = aws_iam_role.apply.id
  policy = data.aws_iam_policy_document.apply_workload_iam.json
}

resource "aws_iam_role_policy" "apply_state_and_evidence" {
  name   = "state-and-evidence"
  role   = aws_iam_role.apply.id
  policy = data.aws_iam_policy_document.state_and_evidence.json
}
