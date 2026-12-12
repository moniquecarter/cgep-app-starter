variable "aws_region" {
  type    = string
  default = "us-east-2" # the only region the organization's SCP allows
}

variable "name_prefix" {
  type    = string
  default = "acme-health-intake"
}

variable "github_owner" {
  type    = string
  default = "moniquecarter"
}

variable "github_repo" {
  type    = string
  default = "cgep-app-starter"
}

variable "evidence_vault_bucket" {
  type        = string
  description = "Name of the Object Lock evidence vault (terraform output evidence_vault in terraform/)."
}
