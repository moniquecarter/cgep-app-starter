# Remote state, shared by the admin's machine and the pipeline.
# Bucket, key and KMS key are created by bootstrap/ (applied once, by hand).
# Native S3 locking: a .tflock object next to the state, no DynamoDB table.
terraform {
  backend "s3" {
    bucket       = "acme-health-intake-tfstate-b8049396"
    key          = "acme-health-intake/terraform.tfstate"
    region       = "us-east-2"
    encrypt      = true
    kms_key_id   = "alias/acme-health-intake-tfstate"
    use_lockfile = true
  }
}
