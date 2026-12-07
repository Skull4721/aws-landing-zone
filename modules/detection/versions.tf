terraform {
  # 1.9+ is needed for cross-variable validation and for
  # `override_during = plan` in the native tests.
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.60, < 6.0"
    }
  }
}
