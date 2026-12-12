# Bootstrap: what the pipeline needs before it can run itself.
#
#   - an S3 bucket for the main stack's Terraform state (own KMS key, versioned,
#     TLS-only, native S3 state locking)
#   - GitHub OIDC trust, so workflows get short-lived AWS credentials (no keys)
#   - two roles: "plan" for pull requests, "apply" for pushes to main
#
# Applied once, by hand, by the admin. Deliberately outside terraform/ and the
# pipeline: the pipeline cannot change its own permissions. Its state stays local
# (gitignored), like the CGE-AZ bootstrap.
#
# HIPAA 164.312(a)(1) Access control, 164.312(d) Person or entity authentication.

terraform {
  required_version = ">= 1.10" # native S3 state locking (use_lockfile)
  required_providers {
    aws    = { source = "hashicorp/aws", version = "~> 5.0" }
    random = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = {
      Project   = "acme-health-intake"
      ManagedBy = "terraform-bootstrap"
      Workload  = "grc-pipeline"
    }
  }
}

data "aws_caller_identity" "current" {}

resource "random_id" "suffix" {
  byte_length = 4
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  state_name = "${var.name_prefix}-tfstate-${random_id.suffix.hex}"
  state_key  = "${var.name_prefix}/terraform.tfstate"

  # GitHub changed the OIDC "sub" claim for repositories created after
  # 2026-07-15 to include owner and repo IDs. Trust both formats.
  sub_pull_request = [
    "repo:${var.github_owner}/${var.github_repo}:pull_request",
    "repo:${var.github_owner}@*/${var.github_repo}@*:pull_request",
  ]
  sub_main = [
    "repo:${var.github_owner}/${var.github_repo}:ref:refs/heads/main",
    "repo:${var.github_owner}@*/${var.github_repo}@*:ref:refs/heads/main",
  ]
}
