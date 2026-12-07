# Dev: cheap and easy to tear down. No NAT gateway, short log retention,
# log buckets can be force-destroyed, KMS keys use the shortest deletion window.

locals {
  name_prefix = "lz-dev"

  tags = {
    Project     = "aws-landing-zone"
    Environment = "dev"
    ManagedBy   = "terraform"
  }
}

module "alerting" {
  source = "../../modules/alerting"

  name_prefix                 = local.name_prefix
  email_subscriptions         = var.security_alert_emails
  kms_deletion_window_in_days = 7
  tags                        = local.tags
}

module "baseline_iam" {
  source = "../../modules/baseline-iam"

  name_prefix            = local.name_prefix
  trusted_principal_arns = var.trusted_principal_arns
  enable_access_analyzer = true
  tags                   = local.tags
}

module "logging" {
  source = "../../modules/logging"

  name_prefix                   = local.name_prefix
  cloudwatch_log_retention_days = 30
  glacier_transition_days       = 30
  log_expiration_days           = 90
  access_log_expiration_days    = 30
  force_destroy                 = true
  kms_deletion_window_in_days   = 7
  alarm_sns_topic_arn           = module.alerting.topic_arn
  tags                          = local.tags
}

module "detection" {
  source = "../../modules/detection"

  name_prefix                            = local.name_prefix
  config_bucket_name                     = module.logging.log_bucket_name
  config_kms_key_arn                     = module.logging.kms_key_arn
  guardduty_finding_publishing_frequency = "SIX_HOURS"
  enable_finding_alerts                  = true
  alert_sns_topic_arn                    = module.alerting.topic_arn
  tags                                   = local.tags
}

module "account_guardrails" {
  source = "../../modules/account-guardrails"

  name_prefix              = local.name_prefix
  monthly_budget_limit_usd = var.monthly_budget_limit_usd
  budget_alert_emails      = var.budget_alert_emails
}

module "network" {
  source = "../../modules/network"

  name_prefix             = local.name_prefix
  vpc_cidr                = "10.20.0.0/16"
  enable_nat_gateway      = false
  flow_log_retention_days = 14
  flow_log_kms_key_arn    = module.logging.kms_key_arn
  tags                    = local.tags
}
