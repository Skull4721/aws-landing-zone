# baseline-iam

Account password policy, MFA enforcement, break-glass and auditor roles, IAM Access Analyzer.

## What it creates

- **Password policy**: 14+ characters, all four character classes, 24 remembered passwords.
- **MFA enforcement group** (`<prefix>-mfa-enforced`): based on the AWS example policy that lets users manage their own MFA. Until a member signs in with MFA, everything is denied except changing their password and registering an MFA device. `BoolIfExists` also blocks long-term access keys used without an MFA session.
- **Break-glass role**: `AdministratorAccess`, assumable only with MFA used in the last hour (configurable), one-hour sessions. Every use shows up in CloudTrail and trips the root/IAM alarms if misused.
- **Auditor role**: `SecurityAudit` + `ViewOnlyAccess`. It can read security configuration but not data (no S3 object or secret reads), unlike `ReadOnlyAccess`.
- **IAM Access Analyzer** (account zone of trust): reports resources shared outside the account.

This module creates no IAM users and no access keys. Add people to the MFA group yourself, or better, use IAM Identity Center.

## Usage

```hcl
module "baseline_iam" {
  source      = "../../modules/baseline-iam"
  name_prefix = "lz-dev"
}
```

## Inputs

| Name | Type | Default | Description |
|---|---|---|---|
| `name_prefix` | `string` | required | Prefix for IAM group, role and analyzer names, for example "lz-dev". |
| `password_minimum_length` | `number` | `14` | Minimum IAM user password length. CIS AWS Foundations recommends at least 14. |
| `password_reuse_prevention` | `number` | `24` | Number of previous passwords a user cannot reuse (1-24). |
| `password_max_age_days` | `number` | `90` | Days before an IAM user password expires. Set 0 to disable expiry (NIST 800-63B prefers no forced rotation when MFA is enforced). |
| `trusted_principal_arns` | `list(string)` | `[]` | IAM principals allowed to assume the break-glass and auditor roles (MFA still required). Empty means any principal in this account that has an IAM policy allowing sts:AssumeRole on the role. |
| `role_max_session_duration_seconds` | `number` | `3600` | Maximum session length for the break-glass and auditor roles, in seconds (3600-43200). Short sessions limit the damage from a leaked session token. |
| `mfa_max_age_seconds` | `number` | `3600` | How recently the caller must have authenticated with MFA to assume the break-glass role, in seconds. |
| `enable_access_analyzer` | `bool` | `true` | Create an account-level IAM Access Analyzer that reports resources shared outside the account. It has no charge for external access findings. |
| `tags` | `map(string)` | `{}` | Tags added to every taggable resource in this module. |

## Outputs

| Name | Description |
|---|---|
| `mfa_enforced_group_name` | IAM group to add human users to. Members can do nothing except set up MFA until they sign in with MFA. |
| `enforce_mfa_policy_arn` | ARN of the MFA enforcement policy, for attaching to other groups. |
| `break_glass_role_arn` | ARN of the MFA-protected break-glass administrator role. |
| `auditor_role_arn` | ARN of the MFA-protected read-only security auditor role. |
| `access_analyzer_arn` | ARN of the IAM Access Analyzer, or null when disabled. |

## Tests

`tests/*.tftest.hcl` runs with a mocked AWS provider and `command = plan`, so no credentials are needed:

```bash
terraform init && terraform test
```
