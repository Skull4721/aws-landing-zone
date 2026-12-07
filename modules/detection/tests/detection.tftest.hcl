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

  mock_data "aws_region" {
    override_during = plan
    defaults = {
      name = "us-east-1"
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
  name_prefix        = "lz-test"
  config_bucket_name = "lz-test-logs-123456789012-us-east-1"
  config_kms_key_arn = "arn:aws:kms:us-east-1:123456789012:key/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
}

run "guardduty_enabled_by_default" {
  command = plan

  assert {
    condition     = length(aws_guardduty_detector.this) == 1 && aws_guardduty_detector.this[0].enable == true
    error_message = "A GuardDuty detector must be enabled by default."
  }
}

run "security_hub_subscribes_to_fsbp" {
  command = plan

  assert {
    condition     = aws_securityhub_account.this[0].enable_default_standards == false
    error_message = "Standards should be chosen explicitly, not via the default set."
  }

  assert {
    condition     = aws_securityhub_standards_subscription.fsbp[0].standards_arn == "arn:aws:securityhub:us-east-1::standards/aws-foundational-security-best-practices/v/1.0.0"
    error_message = "Security Hub must subscribe to AWS Foundational Security Best Practices v1.0.0."
  }
}

run "config_records_everything_and_delivers_encrypted" {
  command = plan

  assert {
    condition     = aws_config_configuration_recorder.this[0].recording_group[0].all_supported == true
    error_message = "The Config recorder must record all supported resource types."
  }

  assert {
    condition     = aws_config_delivery_channel.this[0].s3_kms_key_arn == var.config_kms_key_arn
    error_message = "Config must deliver to S3 with the log KMS key."
  }

  assert {
    condition     = aws_config_configuration_recorder_status.this[0].is_enabled == true
    error_message = "The Config recorder must be turned on, not only created."
  }
}

run "config_rules_cover_baseline_checks" {
  command = plan

  assert {
    condition = toset([for r in aws_config_config_rule.managed : one(r.source).source_identifier]) == toset([
      "S3_BUCKET_PUBLIC_READ_PROHIBITED",
      "ROOT_ACCOUNT_MFA_ENABLED",
      "ENCRYPTED_VOLUMES",
      "INCOMING_SSH_DISABLED",
      "CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED",
    ])
    error_message = "The expected AWS managed Config rules must be deployed."
  }
}

run "everything_can_be_switched_off" {
  command = plan

  variables {
    enable_guardduty    = false
    enable_security_hub = false
    enable_config       = false
  }

  assert {
    condition = (
      length(aws_guardduty_detector.this) == 0 &&
      length(aws_securityhub_account.this) == 0 &&
      length(aws_config_configuration_recorder.this) == 0 &&
      length(aws_config_config_rule.managed) == 0
    )
    error_message = "Disabled services must not create resources."
  }
}

run "finding_alerts_off_by_default" {
  command = plan

  assert {
    condition     = length(aws_cloudwatch_event_rule.guardduty_findings) == 0
    error_message = "No EventBridge rule should exist unless finding alerts are enabled."
  }
}

run "finding_alerts_route_high_severity_to_sns" {
  command = plan

  variables {
    enable_finding_alerts = true
    alert_sns_topic_arn   = "arn:aws:sns:us-east-1:123456789012:lz-test-security-alerts"
  }

  assert {
    condition     = jsondecode(aws_cloudwatch_event_rule.guardduty_findings[0].event_pattern).detail.severity[0].numeric[1] == 7
    error_message = "The rule should match severity >= 7 by default."
  }

  assert {
    condition     = aws_cloudwatch_event_target.guardduty_to_sns[0].arn == "arn:aws:sns:us-east-1:123456789012:lz-test-security-alerts"
    error_message = "Findings must be sent to the alerts topic."
  }
}
