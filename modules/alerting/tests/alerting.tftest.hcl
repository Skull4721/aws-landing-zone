# Native Terraform tests. `mock_provider` means no AWS credentials are
# needed and nothing is created; every run uses `command = plan`.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    override_during = plan
    defaults = {
      account_id = "123456789012"
      arn        = "arn:aws:iam::123456789012:user/test"
      user_id    = "AIDATESTUSER"
    }
  }

  mock_data "aws_partition" {
    override_during = plan
    defaults = {
      partition  = "aws"
      dns_suffix = "amazonaws.com"
    }
  }

  mock_data "aws_iam_policy_document" {
    override_during = plan
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

variables {
  name_prefix = "lz-test"
}

run "topic_is_encrypted_with_rotating_cmk" {
  command = plan

  override_resource {
    target          = aws_kms_key.sns
    override_during = plan
    values = {
      arn    = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"
      key_id = "11111111-2222-3333-4444-555555555555"
    }
  }

  assert {
    condition     = aws_sns_topic.security_alerts.kms_master_key_id == "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"
    error_message = "The security alerts topic must be encrypted with the module's customer managed KMS key."
  }

  assert {
    condition     = aws_kms_key.sns.enable_key_rotation == true
    error_message = "KMS key rotation must be enabled."
  }

  assert {
    condition     = aws_sns_topic.security_alerts.name == "lz-test-security-alerts"
    error_message = "Topic name should follow the <prefix>-security-alerts convention."
  }
}

run "no_email_subscriptions_by_default" {
  command = plan

  assert {
    condition     = length(aws_sns_topic_subscription.email) == 0
    error_message = "No subscriptions should be created when no emails are given."
  }
}

run "one_subscription_per_email" {
  command = plan

  variables {
    email_subscriptions = ["secops@example.com", "oncall@example.com"]
  }

  assert {
    condition     = length(aws_sns_topic_subscription.email) == 2
    error_message = "Expected one email subscription per address."
  }

  assert {
    condition     = aws_sns_topic_subscription.email["secops@example.com"].protocol == "email"
    error_message = "Subscriptions must use the email protocol."
  }
}

run "rejects_invalid_email" {
  command = plan

  variables {
    email_subscriptions = ["not-an-email"]
  }

  expect_failures = [var.email_subscriptions]
}
