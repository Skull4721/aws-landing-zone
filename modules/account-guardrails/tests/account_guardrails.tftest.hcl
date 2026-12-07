# Native Terraform tests. `mock_provider` means no AWS credentials are
# needed and nothing is created; every run uses `command = plan`.

mock_provider "aws" {}

variables {
  name_prefix              = "lz-test"
  monthly_budget_limit_usd = 15
  budget_alert_emails      = ["billing@example.com"]
}

run "s3_account_public_access_fully_blocked" {
  command = plan

  assert {
    condition = alltrue([
      aws_s3_account_public_access_block.this[0].block_public_acls,
      aws_s3_account_public_access_block.this[0].block_public_policy,
      aws_s3_account_public_access_block.this[0].ignore_public_acls,
      aws_s3_account_public_access_block.this[0].restrict_public_buckets,
    ])
    error_message = "The account-level S3 public access block must enable all four settings."
  }
}

run "ebs_encrypted_by_default" {
  command = plan

  assert {
    condition     = aws_ebs_encryption_by_default.this.enabled == true
    error_message = "EBS encryption by default must be enabled."
  }

  assert {
    condition     = length(aws_ebs_default_kms_key.this) == 0
    error_message = "No custom EBS key should be set unless one is given."
  }
}

run "budget_alerts_at_80_and_100_percent" {
  command = plan

  assert {
    condition     = aws_budgets_budget.monthly.limit_amount == "15.00" && aws_budgets_budget.monthly.time_unit == "MONTHLY"
    error_message = "Budget should be a monthly USD 15.00 cost budget."
  }

  assert {
    condition = toset([for n in aws_budgets_budget.monthly.notification : "${n.notification_type}:${n.threshold}"]) == toset([
      "ACTUAL:80", "ACTUAL:100", "FORECASTED:100",
    ])
    error_message = "Expected actual-spend alerts at 80% and 100% plus a 100% forecast alert."
  }

  assert {
    condition = alltrue([
      for n in aws_budgets_budget.monthly.notification : contains(n.subscriber_email_addresses, "billing@example.com")
    ])
    error_message = "Every budget notification must email the configured address."
  }
}

run "forecast_alert_can_be_disabled" {
  command = plan

  variables {
    budget_forecast_alert = false
  }

  assert {
    condition     = length(aws_budgets_budget.monthly.notification) == 2
    error_message = "Only the two actual-spend alerts should remain."
  }
}

run "rejects_invalid_budget_email" {
  command = plan

  variables {
    budget_alert_emails = ["billing"]
  }

  expect_failures = [var.budget_alert_emails]
}

run "rejects_zero_budget" {
  command = plan

  variables {
    monthly_budget_limit_usd = 0
  }

  expect_failures = [var.monthly_budget_limit_usd]
}
