# account-guardrails

Account-wide S3 public access block, EBS encryption by default and a cost budget.

## What it creates

- **S3 account public access block**: all four settings on, overriding any bucket-level setting.
- **EBS encryption by default** in this region (optionally with your own KMS key).
- **AWS Budgets**: monthly cost budget with email alerts at 80% and 100% of actual spend and at 100% of forecasted spend.

### Default VPC
Terraform's `aws_default_vpc` can only adopt a default VPC, not delete it cleanly, so this module leaves default VPCs alone. Once nothing uses them, delete them with the AWS CLI in each region (detach and delete the internet gateway, delete the subnets, then the VPC):

```bash
aws ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[].VpcId' --region us-east-1
```

The console's *Delete VPC* action does all the steps for you.

## Usage

```hcl
module "account_guardrails" {
  source                   = "../../modules/account-guardrails"
  name_prefix              = "lz-dev"
  monthly_budget_limit_usd = 10
  budget_alert_emails      = ["you@example.com"]
}
```

## Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `name_prefix` | `string` | required | Prefix for resource names, for example "lz-dev". |
| `enable_s3_account_public_access_block` | `bool` | `true` | Block public access for every S3 bucket in the account, regardless of bucket settings. Turn off only if the account must host a public bucket. |
| `ebs_default_kms_key_arn` | `string` | `null` | Customer managed KMS key for default EBS encryption. Null keeps the AWS managed aws/ebs key, which is enough for most accounts. |
| `monthly_budget_limit_usd` | `number` | required | Monthly cost budget in USD. Alerts fire at each percentage in budget_alert_thresholds. |
| `budget_alert_thresholds` | `list(number)` | `[80, 100]` | Percentages of the monthly budget that trigger an email based on actual spend. |
| `budget_forecast_alert` | `bool` | `true` | Also email when forecasted spend for the month is above 100% of the budget, so you hear about it before the money is spent. |
| `budget_alert_emails` | `list(string)` | required | Email addresses that receive budget alerts (1-10). AWS Budgets emails them directly; no subscription confirmation is needed. |

## Outputs

| Name | Description |
|---|---|
| `s3_account_public_access_block_enabled` | True when the account-level S3 public access block is managed by this module. |
| `ebs_encryption_by_default` | Whether EBS encryption by default is enabled in this region. |
| `budget_name` | Name of the monthly cost budget. |
| `default_vpc_guidance` | Reminder about the default VPC, which this baseline does not delete. |

## Tests

`tests/*.tftest.hcl` runs with a mocked AWS provider and `command = plan`, so no credentials are needed:

```bash
terraform init && terraform test
```
