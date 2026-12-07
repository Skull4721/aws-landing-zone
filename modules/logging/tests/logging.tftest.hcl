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

# Give the KMS key a known ARN at plan time so encryption settings that
# reference it can be asserted.
override_resource {
  target          = aws_kms_key.logs
  override_during = plan
  values = {
    arn    = "arn:aws:kms:us-east-1:123456789012:key/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    key_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
  }
}

variables {
  name_prefix         = "lz-test"
  alarm_sns_topic_arn = "arn:aws:sns:us-east-1:123456789012:lz-test-security-alerts"
}

run "cloudtrail_is_multi_region_with_validation" {
  command = plan

  assert {
    condition     = aws_cloudtrail.this.is_multi_region_trail == true
    error_message = "CloudTrail must be multi-region."
  }

  assert {
    condition     = aws_cloudtrail.this.enable_log_file_validation == true
    error_message = "CloudTrail log file validation must be enabled."
  }

  assert {
    condition     = aws_cloudtrail.this.include_global_service_events == true
    error_message = "CloudTrail must include global service events (IAM, STS, CloudFront)."
  }

  assert {
    condition     = aws_cloudtrail.this.kms_key_id == "arn:aws:kms:us-east-1:123456789012:key/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    error_message = "CloudTrail must encrypt log files with the module's KMS key."
  }
}

run "log_buckets_block_all_public_access" {
  command = plan

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.logs.block_public_acls,
      aws_s3_bucket_public_access_block.logs.block_public_policy,
      aws_s3_bucket_public_access_block.logs.ignore_public_acls,
      aws_s3_bucket_public_access_block.logs.restrict_public_buckets,
    ])
    error_message = "The log bucket must block all four kinds of public access."
  }

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.access_logs.block_public_acls,
      aws_s3_bucket_public_access_block.access_logs.block_public_policy,
      aws_s3_bucket_public_access_block.access_logs.ignore_public_acls,
      aws_s3_bucket_public_access_block.access_logs.restrict_public_buckets,
    ])
    error_message = "The access log bucket must block all four kinds of public access."
  }

  assert {
    condition     = aws_s3_bucket_ownership_controls.logs.rule[0].object_ownership == "BucketOwnerEnforced"
    error_message = "ACLs must be disabled on the log bucket (BucketOwnerEnforced)."
  }
}

run "log_bucket_is_kms_encrypted_versioned_and_archived" {
  command = plan

  assert {
    condition = alltrue([
      for r in aws_s3_bucket_server_side_encryption_configuration.logs.rule :
      r.apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms"
    ])
    error_message = "The log bucket must use SSE-KMS by default."
  }

  assert {
    condition     = aws_s3_bucket_versioning.logs.versioning_configuration[0].status == "Enabled"
    error_message = "Versioning must be enabled on the log bucket."
  }

  assert {
    condition = anytrue([
      for t in aws_s3_bucket_lifecycle_configuration.logs.rule[0].transition :
      t.storage_class == "GLACIER" && t.days == 90
    ])
    error_message = "Logs should move to Glacier after 90 days by default."
  }

  assert {
    condition     = aws_s3_bucket_logging.logs.target_prefix == "s3-access/lz-test-logs-123456789012-us-east-1/"
    error_message = "Server access logging must be enabled on the log bucket."
  }
}

run "bucket_names_are_valid_and_unique_per_account_region" {
  command = plan

  assert {
    condition     = aws_s3_bucket.logs.bucket == "lz-test-logs-123456789012-us-east-1"
    error_message = "Default log bucket name should include account id and region."
  }

  assert {
    condition     = length(aws_s3_bucket.access_logs.bucket) <= 63
    error_message = "Access log bucket name must fit the 63 character S3 limit."
  }

  assert {
    condition     = aws_s3_bucket.logs.force_destroy == false
    error_message = "force_destroy must default to false (deletion protection)."
  }
}

run "long_custom_bucket_name_is_truncated" {
  command = plan

  variables {
    log_bucket_name = "a-very-long-bucket-name-for-audit-logs-in-the-test-account-xyz"
  }

  assert {
    condition     = length(aws_s3_bucket.access_logs.bucket) <= 63
    error_message = "Access log bucket name must be truncated to 63 characters."
  }
}

run "cis_alarms_cover_required_events" {
  command = plan

  assert {
    condition = alltrue([
      for k in ["root_account_usage", "console_signin_without_mfa", "iam_policy_changes", "cloudtrail_config_changes", "security_group_changes"] :
      contains(keys(aws_cloudwatch_metric_alarm.cis), k)
    ])
    error_message = "All CIS monitoring alarms must exist."
  }

  assert {
    condition = alltrue([
      for a in aws_cloudwatch_metric_alarm.cis : contains(a.alarm_actions, "arn:aws:sns:us-east-1:123456789012:lz-test-security-alerts")
    ])
    error_message = "Every alarm must notify the security alerts topic."
  }

  assert {
    condition     = aws_cloudwatch_log_metric_filter.cis["root_account_usage"].log_group_name == "/aws/cloudtrail/lz-test-account-trail"
    error_message = "Metric filters must read the CloudTrail log group."
  }
}

run "cloudwatch_log_group_is_encrypted_with_retention" {
  command = plan

  assert {
    condition     = aws_cloudwatch_log_group.cloudtrail.retention_in_days == 90
    error_message = "Default retention should be 90 days."
  }

  assert {
    condition     = aws_cloudwatch_log_group.cloudtrail.kms_key_id == "arn:aws:kms:us-east-1:123456789012:key/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    error_message = "The CloudTrail log group must be KMS-encrypted."
  }
}

run "rejects_unsupported_retention" {
  command = plan

  variables {
    # 0 (never expire) is valid for CloudWatch but rejected by this module.
    cloudwatch_log_retention_days = 0
  }

  expect_failures = [var.cloudwatch_log_retention_days]
}

run "rejects_expiry_before_glacier_transition" {
  command = plan

  variables {
    glacier_transition_days = 120
    log_expiration_days     = 60
  }

  expect_failures = [var.log_expiration_days]
}
