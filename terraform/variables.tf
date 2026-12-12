variable "aws_region" {
  type        = string
  description = "AWS region for the starter."
  default     = "us-east-2"
}

variable "lambda_reserved_concurrency" {
  type        = number
  description = "Maximum parallel executions of the intake Lambda (GAP-06). AWS requires 10 unreserved executions to remain in the account, so this needs an account concurrency limit above 10 + this value."
  default     = 5

  validation {
    condition     = var.lambda_reserved_concurrency >= 1
    error_message = "lambda_reserved_concurrency must be at least 1; 0 would block every invocation."
  }
}

variable "vault_lock_mode" {
  type        = string
  description = "Object Lock mode for the evidence vault. GOVERNANCE: break-glass can bypass. COMPLIANCE: nobody can."
  default     = "GOVERNANCE"
  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.vault_lock_mode)
    error_message = "vault_lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "vault_retention_days" {
  type        = number
  description = "Default Object Lock retention for every evidence object. Must outlast grading and any resubmission."
  default     = 90
  validation {
    condition     = var.vault_retention_days >= 30
    error_message = "vault_retention_days must be at least 30, so evidence outlives the review window."
  }
}

variable "vault_break_glass_user" {
  type        = string
  description = "IAM user name allowed to bypass vault retention or delete the vault (besides the account root)."
  default     = "bob-the-builder"
}

variable "state_bucket" {
  type        = string
  description = "Terraform state bucket created by bootstrap/ (same name as in backend.tf). CloudTrail records data events on it."
  default     = "acme-health-intake-tfstate-b8049396"
}
