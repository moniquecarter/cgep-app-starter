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
