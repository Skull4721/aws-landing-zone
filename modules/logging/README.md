# logging

Multi-region CloudTrail, KMS-encrypted log bucket, CloudWatch Logs and CIS monitoring alarms.

## What it creates

- **CloudTrail**: multi-region, global service events, log file validation, SSE-KMS, delivered to S3 and to a KMS-encrypted CloudWatch Logs group.
- **Log bucket**: SSE-KMS with S3 Bucket Keys, versioning, lifecycle to Glacier Flexible Retrieval then expiry, ACLs disabled, all public access blocked, server access logging to a second bucket. Bucket policy: CloudTrail write access scoped with `aws:SourceArn`, deny non-TLS requests, deny uploads that ask for anything other than SSE-KMS (CloudTrail digest files, which AWS always writes with SSE-S3, are excluded), and when `force_destroy = false`, deny log deletion except for listed principals.
- **Access log bucket**: SSE-S3 (S3 server access logging does not support SSE-KMS on the target), versioned, public access blocked, TLS-only.
- **CIS monitoring**: metric filters + alarms (to your SNS topic) for root account usage, console sign-in without MFA, IAM policy changes, CloudTrail configuration changes and security group changes. Patterns are the ones AWS Security Hub documents for controls CloudWatch.1, .3, .4, .5 and .10.

The KMS key policy also lets CloudWatch Logs use the key for any log group in the account and region, so other modules (VPC flow logs) can reuse `kms_key_arn`.

## Usage

```hcl
module "logging" {
  source              = "../../modules/logging"
  name_prefix         = "lz-dev"
  alarm_sns_topic_arn = module.alerting.topic_arn
}
```

## Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `name_prefix` | `string` | required | Prefix for resource names, for example "lz-dev". Also used in the default log bucket name. |
| `log_bucket_name` | `string` | `null` | Name of the central log bucket. Leave null to use <prefix>-logs-<account id>-<region>, which is globally unique. |
| `cloudwatch_log_retention_days` | `number` | `90` | Retention for the CloudTrail CloudWatch Logs group. Must be a value CloudWatch Logs accepts. The S3 copy is kept separately (see log_expiration_days). |
| `glacier_transition_days` | `number` | `90` | Days after which log objects move to S3 Glacier Flexible Retrieval. |
| `log_expiration_days` | `number` | `365` | Days after which log objects are deleted. Must be greater than glacier_transition_days. |
| `access_log_expiration_days` | `number` | `90` | Days to keep S3 server access logs for the log bucket. |
| `force_destroy` | `bool` | `false` | Allow terraform destroy to delete the log buckets while they still contain objects. Keep false in production (it acts as deletion protection); true is convenient for short-lived dev accounts. |
| `kms_deletion_window_in_days` | `number` | `30` | Waiting period before the log KMS key is deleted after a destroy. 7-30 days; use 30 in production. |
| `alarm_sns_topic_arn` | `string` | required | SNS topic that receives the CIS monitoring alarms. Use the alerting module's topic_arn output. |
| `tags` | `map(string)` | `{}` | Tags added to every taggable resource in this module. |
| `log_deletion_exempt_principal_arns` | `list(string)` | `[]` | IAM principal ARNs (for example the break-glass role) still allowed to delete log objects when force_destroy is false. Empty means nobody can delete them outside the lifecycle rule. |

## Outputs

| Name | Description |
|---|---|
| `log_bucket_name` | Name of the central, KMS-encrypted log bucket (CloudTrail and AWS Config). |
| `log_bucket_arn` | ARN of the central log bucket. |
| `access_log_bucket_name` | Name of the bucket that receives S3 server access logs for the log bucket. |
| `kms_key_arn` | ARN of the KMS key for logs. Reuse it for other CloudWatch Logs groups in this account and region (for example VPC flow logs) and for AWS Config delivery. |
| `cloudtrail_arn` | ARN of the multi-region CloudTrail trail. |
| `cloudtrail_log_group_name` | CloudWatch Logs group that receives CloudTrail events. |
| `cis_alarm_names` | Map of CIS monitoring check to CloudWatch alarm name. |

## Tests

`tests/*.tftest.hcl` runs with a mocked AWS provider and `command = plan`, so no credentials are needed:

```bash
terraform init && terraform test
```
