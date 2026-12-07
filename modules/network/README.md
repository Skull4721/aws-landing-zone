# network

VPC with public and private subnets across 2-3 AZs, optional NAT gateway, flow logs and a locked-down default security group.

## What it creates

- /24 public subnets (netnums 0-2) and private subnets (netnums 10-12); no subnet assigns public IPs automatically.
- Internet gateway with a public route table; one private route table.
- **NAT gateway: off by default.** A NAT gateway is billed per hour even when idle. With it off, private subnets have no internet egress. When on, a single NAT gateway is used (cheaper, but private egress depends on one AZ).
- Free S3 gateway endpoint on the private route table.
- VPC flow logs (all traffic) to a KMS-encrypted CloudWatch Logs group, using a role scoped to that group.
- The VPC's default security group is adopted with no rules, so anything launched without a security group gets no network access.

## Usage

```hcl
module "network" {
  source               = "../../modules/network"
  name_prefix          = "lz-dev"
  flow_log_kms_key_arn = module.logging.kms_key_arn
}
```

## Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `name_prefix` | `string` | required | Prefix for resource names, for example "lz-dev". |
| `vpc_cidr` | `string` | `"10.20.0.0/16"` | IPv4 CIDR block for the VPC. A /16 leaves room for /24 subnets per AZ. |
| `az_count` | `number` | `2` | Number of Availability Zones to spread subnets across (2 or 3). |
| `availability_zones` | `list(string)` | `[]` | Explicit Availability Zone names. Leave empty to use the first az_count zones the region reports as available. |
| `enable_nat_gateway` | `bool` | `false` | Create one NAT gateway so private subnets can reach the internet. Off by default because a NAT gateway is billed per hour even when idle. |
| `enable_s3_gateway_endpoint` | `bool` | `true` | Add an S3 gateway endpoint to the private route table. Gateway endpoints have no hourly charge and keep S3 traffic off the NAT gateway. |
| `flow_log_traffic_type` | `string` | `"ALL"` | Which traffic VPC flow logs record: ACCEPT, REJECT or ALL. |
| `flow_log_retention_days` | `number` | `30` | Retention for the VPC flow log group. Must be a value CloudWatch Logs accepts. |
| `flow_log_kms_key_arn` | `string` | required | KMS key ARN that encrypts the flow log group. Its key policy must allow the CloudWatch Logs service (the logging module's kms_key_arn does). |
| `tags` | `map(string)` | `{}` | Tags added to every taggable resource in this module. |

## Outputs

| Name | Description |
|---|---|
| `vpc_id` | ID of the VPC. |
| `vpc_cidr` | CIDR block of the VPC. |
| `availability_zones` | Availability Zones the subnets are spread across. |
| `public_subnet_ids` | IDs of the public subnets, one per AZ. Use them for load balancers, not for instances. |
| `private_subnet_ids` | IDs of the private subnets, one per AZ. They reach the internet only when the NAT gateway is enabled. |
| `nat_gateway_id` | ID of the NAT gateway, or null when it is disabled. |
| `default_security_group_id` | ID of the VPC's default security group, which has no rules. |
| `flow_log_group_name` | CloudWatch Logs group that receives VPC flow logs. |

## Tests

`tests/*.tftest.hcl` runs with a mocked AWS provider and `command = plan`, so no credentials are needed:

```bash
terraform init && terraform test
```
