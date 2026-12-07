# alerting

Encrypted SNS topic for security alerts.

## What it creates

Creates a customer managed KMS key (rotation on), an SNS topic encrypted with it, a topic policy that lets only this account's CloudWatch alarms and EventBridge rules publish (with an `aws:SourceAccount` condition and a TLS-only deny), and optional email subscriptions.

Why a customer managed key: CloudWatch alarms cannot publish to a topic encrypted with the AWS managed `alias/aws/sns` key, because that key's policy cannot be edited to allow the `cloudwatch.amazonaws.com` service.

Email subscriptions stay pending until each recipient clicks the confirmation link AWS sends.

## Usage

```hcl
module "alerting" {
  source              = "../../modules/alerting"
  name_prefix         = "lz-dev"
  email_subscriptions = ["secops@example.com"]
}
```

## Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `name_prefix` | `string` | required | Prefix for every resource name, for example "lz-dev". Lowercase letters, digits and hyphens. |
| `email_subscriptions` | `list(string)` | `[]` | Email addresses subscribed to the security alerts topic. Each address must confirm the subscription from the email AWS sends. |
| `kms_deletion_window_in_days` | `number` | `30` | Waiting period before the topic's KMS key is deleted after a destroy. 7-30 days; use 30 in production. |
| `tags` | `map(string)` | `{}` | Tags added to every taggable resource in this module. |

## Outputs

| Name | Description |
|---|---|
| `topic_arn` | ARN of the encrypted security alerts SNS topic. Pass it to alarms and EventBridge rules. |
| `topic_name` | Name of the security alerts SNS topic. |
| `kms_key_arn` | ARN of the customer managed KMS key that encrypts the topic. |
| `email_subscription_count` | Number of email subscriptions created. Each one stays pending until the recipient confirms it. |

## Tests

`tests/*.tftest.hcl` runs with a mocked AWS provider and `command = plan`, so no credentials are needed:

```bash
terraform init && terraform test
```
