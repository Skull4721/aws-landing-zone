# detection

GuardDuty, Security Hub (AWS Foundational Security Best Practices) and AWS Config with managed rules.

## What it creates

- **GuardDuty** detector (one per account and region).
- **Security Hub** with default standards off and an explicit subscription to AWS Foundational Security Best Practices v1.0.0, consolidated control findings.
- **AWS Config**: recorder for all supported resource types, delivery to the central log bucket with the log KMS key, using a dedicated IAM role (`AWS_ConfigRole` + a scoped delivery policy) instead of the service-linked role, so the module works whether or not that role already exists.
- **Managed Config rules**: `s3-bucket-public-read-prohibited`, `root-account-mfa-enabled`, `encrypted-volumes`, `restricted-ssh` (identifier `INCOMING_SSH_DISABLED`), `cloud-trail-log-file-validation-enabled`.
- **Optional finding alerts**: an EventBridge rule that sends GuardDuty findings with severity 7 or higher to the alerts topic.

All of these are regional. Deploy the module once per region you use; set `config_include_global_resource_types = true` in one region only.

## Usage

```hcl
module "detection" {
  source             = "../../modules/detection"
  name_prefix        = "lz-dev"
  config_bucket_name = module.logging.log_bucket_name
  config_kms_key_arn = module.logging.kms_key_arn
}
```

## Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `name_prefix` | `string` | required | Prefix for resource names, for example "lz-dev". |
| `enable_guardduty` | `bool` | `true` | Create a GuardDuty detector in this region. Only one detector can exist per account and region. |
| `guardduty_finding_publishing_frequency` | `string` | `"FIFTEEN_MINUTES"` | How often GuardDuty sends updates for existing findings to EventBridge: FIFTEEN_MINUTES, ONE_HOUR or SIX_HOURS. New findings are always sent within about five minutes. |
| `enable_security_hub` | `bool` | `true` | Enable AWS Security Hub with the AWS Foundational Security Best Practices standard. Most of its checks need AWS Config recording, so keep enable_config on as well. |
| `enable_config` | `bool` | `true` | Enable the AWS Config recorder, delivery channel and managed rules. |
| `config_bucket_name` | `string` | required | S3 bucket that receives AWS Config snapshots and history (the logging module's log_bucket_name output). |
| `config_s3_key_prefix` | `string` | `"config"` | Key prefix for AWS Config objects inside config_bucket_name. |
| `config_kms_key_arn` | `string` | required | KMS key ARN AWS Config uses to encrypt delivered objects (the logging module's kms_key_arn output). |
| `config_snapshot_frequency` | `string` | `"TwentyFour_Hours"` | How often AWS Config delivers a full configuration snapshot to S3. |
| `config_include_global_resource_types` | `bool` | `true` | Record global resources such as IAM users and roles. Enable it in exactly one region to avoid paying for duplicate configuration items. |
| `enable_finding_alerts` | `bool` | `false` | Send high-severity GuardDuty findings to alert_sns_topic_arn through an EventBridge rule. |
| `alert_sns_topic_arn` | `string` | `null` | SNS topic for GuardDuty finding alerts (the alerting module's topic_arn output). Required when enable_finding_alerts is true. |
| `finding_alert_min_severity` | `number` | `7` | Lowest GuardDuty severity that triggers an alert. GuardDuty scores findings from 1 to 10; 7 and above is High severity or worse. |
| `tags` | `map(string)` | `{}` | Tags added to every taggable resource in this module. |

## Outputs

| Name | Description |
|---|---|
| `guardduty_detector_id` | ID of the GuardDuty detector, or null when GuardDuty is disabled. |
| `security_hub_standards` | ARNs of the Security Hub standards this module subscribed to. |
| `config_recorder_name` | Name of the AWS Config recorder, or null when Config is disabled. |
| `config_rule_names` | Names of the AWS managed Config rules deployed. |
| `finding_alert_rule_name` | Name of the EventBridge rule that forwards high-severity GuardDuty findings, or null when disabled. |

## Tests

`tests/*.tftest.hcl` runs with a mocked AWS provider and `command = plan`, so no credentials are needed:

```bash
terraform init && terraform test
```
