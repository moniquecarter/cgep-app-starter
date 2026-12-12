output "state_bucket" {
  value       = aws_s3_bucket.state.id
  description = "Goes into terraform/backend.tf."
}

output "state_key" {
  value = local.state_key
}

output "state_kms_key_arn" {
  value       = aws_kms_key.state.arn
  description = "Goes into terraform/backend.tf (kms_key_id)."
}

output "plan_role_arn" {
  value       = aws_iam_role.plan.arn
  description = "GitHub secret AWS_PLAN_ROLE_ARN."
}

output "apply_role_arn" {
  value       = aws_iam_role.apply.arn
  description = "GitHub secret AWS_APPLY_ROLE_ARN."
}
