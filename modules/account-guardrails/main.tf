# ---------------------------------------------------------------------------
# S3: block public access for the whole account
# ---------------------------------------------------------------------------
resource "aws_s3_account_public_access_block" "this" {
  count = var.enable_s3_account_public_access_block ? 1 : 0

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ---------------------------------------------------------------------------
# EBS: encrypt every new volume and snapshot copy in this region by default
# ---------------------------------------------------------------------------
resource "aws_ebs_encryption_by_default" "this" {
  enabled = true
}

resource "aws_ebs_default_kms_key" "this" {
  count = var.ebs_default_kms_key_arn == null ? 0 : 1

  key_arn = var.ebs_default_kms_key_arn
}

# ---------------------------------------------------------------------------
# Cost guardrail: monthly budget with email alerts
# ---------------------------------------------------------------------------
locals {
  # Actual-spend alerts at each threshold, plus an optional forecast alert.
  budget_notifications = concat(
    [for t in var.budget_alert_thresholds : { threshold = t, type = "ACTUAL" }],
    var.budget_forecast_alert ? [{ threshold = 100, type = "FORECASTED" }] : [],
  )
}

resource "aws_budgets_budget" "monthly" {
  name         = "${var.name_prefix}-monthly-cost"
  budget_type  = "COST"
  limit_amount = format("%.2f", var.monthly_budget_limit_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "notification" {
    for_each = local.budget_notifications

    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value.threshold
      threshold_type             = "PERCENTAGE"
      notification_type          = notification.value.type
      subscriber_email_addresses = var.budget_alert_emails
    }
  }
}

# ---------------------------------------------------------------------------
# Default VPC
# Terraform cannot cleanly delete the default VPC (the aws_default_vpc
# resource only adopts it). We leave it alone here and document how to
# remove it with the AWS CLI in the module README. The network module's VPC
# does not depend on it.
# ---------------------------------------------------------------------------
