data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.name

  fsbp_standard_arn = "arn:${local.partition}:securityhub:${local.region}::standards/aws-foundational-security-best-practices/v/1.0.0"

  # A small set of AWS managed Config rules that cover the most common
  # account-level misconfigurations. Rule names match the AWS docs.
  config_rules = {
    "s3-bucket-public-read-prohibited" = {
      identifier       = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
      description      = "Checks that S3 buckets do not allow public read access."
      input_parameters = null
    }
    "root-account-mfa-enabled" = {
      identifier       = "ROOT_ACCOUNT_MFA_ENABLED"
      description      = "Checks that the root user has MFA enabled."
      input_parameters = null
    }
    "encrypted-volumes" = {
      identifier       = "ENCRYPTED_VOLUMES"
      description      = "Checks that attached EBS volumes are encrypted."
      input_parameters = null
    }
    "restricted-ssh" = {
      identifier       = "INCOMING_SSH_DISABLED"
      description      = "Checks that security groups do not allow unrestricted inbound SSH (0.0.0.0/0 or ::/0 on port 22)."
      input_parameters = null
    }
    "cloud-trail-log-file-validation-enabled" = {
      identifier       = "CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED"
      description      = "Checks that CloudTrail log file validation is enabled."
      input_parameters = null
    }
  }

  config_s3_object_prefix = "arn:${local.partition}:s3:::${var.config_bucket_name}/${var.config_s3_key_prefix}/AWSLogs/${local.account_id}/*"
}

# ---------------------------------------------------------------------------
# GuardDuty
# ---------------------------------------------------------------------------
resource "aws_guardduty_detector" "this" {
  #checkov:skip=CKV2_AWS_3:This is a single-account baseline without AWS Organizations, so there is no delegated GuardDuty administrator to configure.
  count = var.enable_guardduty ? 1 : 0

  enable                       = true
  finding_publishing_frequency = var.guardduty_finding_publishing_frequency
  tags                         = var.tags
}

# ---------------------------------------------------------------------------
# Security Hub with AWS Foundational Security Best Practices
# ---------------------------------------------------------------------------
resource "aws_securityhub_account" "this" {
  count = var.enable_security_hub ? 1 : 0

  # Subscribe explicitly below instead of taking whatever the default set is.
  enable_default_standards = false
  # Consolidated control findings: one finding per control, not per standard.
  control_finding_generator = "SECURITY_CONTROL"
  auto_enable_controls      = true
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  count = var.enable_security_hub ? 1 : 0

  standards_arn = local.fsbp_standard_arn

  depends_on = [aws_securityhub_account.this]
}

# ---------------------------------------------------------------------------
# AWS Config
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "config_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "config" {
  count = var.enable_config ? 1 : 0

  name               = "${var.name_prefix}-aws-config"
  description        = "Lets AWS Config read resource configuration and deliver it to the central log bucket."
  assume_role_policy = data.aws_iam_policy_document.config_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "config_managed" {
  count = var.enable_config ? 1 : 0

  role       = aws_iam_role.config[0].name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

data "aws_iam_policy_document" "config_delivery" {
  statement {
    sid       = "CheckBucketAcl"
    effect    = "Allow"
    actions   = ["s3:GetBucketAcl", "s3:ListBucket"]
    resources = ["arn:${local.partition}:s3:::${var.config_bucket_name}"]
  }

  statement {
    sid       = "DeliverConfigObjects"
    effect    = "Allow"
    actions   = ["s3:PutObject", "s3:PutObjectAcl"]
    resources = [local.config_s3_object_prefix]

    condition {
      test     = "StringLike"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }

  statement {
    sid       = "EncryptConfigObjects"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [var.config_kms_key_arn]
  }
}

resource "aws_iam_role_policy" "config_delivery" {
  count = var.enable_config ? 1 : 0

  name   = "deliver-to-log-bucket"
  role   = aws_iam_role.config[0].id
  policy = data.aws_iam_policy_document.config_delivery.json
}

resource "aws_config_configuration_recorder" "this" {
  count = var.enable_config ? 1 : 0

  name     = "${var.name_prefix}-recorder"
  role_arn = aws_iam_role.config[0].arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = var.config_include_global_resource_types
  }
}

resource "aws_config_delivery_channel" "this" {
  count = var.enable_config ? 1 : 0

  name           = "${var.name_prefix}-delivery"
  s3_bucket_name = var.config_bucket_name
  s3_key_prefix  = var.config_s3_key_prefix
  s3_kms_key_arn = var.config_kms_key_arn

  snapshot_delivery_properties {
    delivery_frequency = var.config_snapshot_frequency
  }

  depends_on = [
    aws_config_configuration_recorder.this,
    aws_iam_role_policy.config_delivery,
  ]
}

resource "aws_config_configuration_recorder_status" "this" {
  count = var.enable_config ? 1 : 0

  name       = aws_config_configuration_recorder.this[0].name
  is_enabled = true

  depends_on = [aws_config_delivery_channel.this]
}

resource "aws_config_config_rule" "managed" {
  for_each = var.enable_config ? local.config_rules : {}

  name             = each.key
  description      = each.value.description
  input_parameters = each.value.input_parameters

  source {
    owner             = "AWS"
    source_identifier = each.value.identifier
  }

  tags = var.tags

  depends_on = [aws_config_configuration_recorder_status.this]
}

# ---------------------------------------------------------------------------
# High-severity GuardDuty findings -> SNS (via EventBridge)
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_event_rule" "guardduty_findings" {
  count = var.enable_finding_alerts && var.enable_guardduty ? 1 : 0

  name        = "${var.name_prefix}-guardduty-high-severity"
  description = "GuardDuty findings with severity >= ${var.finding_alert_min_severity}."
  event_pattern = jsonencode({
    "source"      = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    "detail" = {
      "severity" = [{ "numeric" = [">=", var.finding_alert_min_severity] }]
    }
  })
  tags = var.tags
}

resource "aws_cloudwatch_event_target" "guardduty_to_sns" {
  count = var.enable_finding_alerts && var.enable_guardduty ? 1 : 0

  rule      = aws_cloudwatch_event_rule.guardduty_findings[0].name
  target_id = "security-alerts-sns"
  arn       = var.alert_sns_topic_arn
}
