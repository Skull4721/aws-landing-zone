terraform {
  # 1.11+ for S3-native state locking (use_lockfile) without DynamoDB.
  required_version = ">= 1.11.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.90"
    }
  }

  # Partial configuration: bucket, key and region come from backend.hcl
  # (see backend.hcl.example), so no account-specific values are committed.
  backend "s3" {
    use_lockfile = true
    encrypt      = true
  }
}
