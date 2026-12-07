data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition

  # With no explicit list, trust the account itself. That still requires an
  # identity-based policy allowing sts:AssumeRole, plus MFA (see below).
  role_trusted_principals = length(var.trusted_principal_arns) > 0 ? var.trusted_principal_arns : ["arn:${local.partition}:iam::${local.account_id}:root"]

  # SecurityAudit reads security configuration; ViewOnlyAccess lists resources.
  # Neither can read data (S3 objects, DynamoDB items, secrets), unlike the
  # broader ReadOnlyAccess policy.
  auditor_policy_names = ["SecurityAudit", "job-function/ViewOnlyAccess"]
}

# ---------------------------------------------------------------------------
# Account password policy
# ---------------------------------------------------------------------------
resource "aws_iam_account_password_policy" "this" {
  minimum_password_length        = var.password_minimum_length
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  password_reuse_prevention      = var.password_reuse_prevention
  max_password_age               = var.password_max_age_days
  hard_expiry                    = false
}

# ---------------------------------------------------------------------------
# MFA enforcement group
# Based on the AWS IAM example policy "Allows MFA-authenticated IAM users to
# manage their own MFA device". Without MFA, a member can only sign in, set a
# new password and register an MFA device. Everything else is denied.
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "enforce_mfa" {
  statement {
    sid    = "AllowViewAccountInfo"
    effect = "Allow"
    actions = [
      "iam:GetAccountPasswordPolicy",
      "iam:ListVirtualMFADevices",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "AllowManageOwnPasswordAndMfa"
    effect = "Allow"
    actions = [
      "iam:ChangePassword",
      "iam:GetUser",
      "iam:EnableMFADevice",
      "iam:GetMFADevice",
      "iam:ListMFADevices",
      "iam:ResyncMFADevice",
    ]
    # $${aws:username} is an IAM policy variable, escaped so Terraform does not
    # try to interpolate it.
    resources = ["arn:${local.partition}:iam::*:user/$${aws:username}"]
  }

  statement {
    sid       = "AllowCreateOwnVirtualMfaDevice"
    effect    = "Allow"
    actions   = ["iam:CreateVirtualMFADevice"]
    resources = ["arn:${local.partition}:iam::*:mfa/*"]
  }

  # Removing an MFA device is itself a sensitive action, so it needs MFA.
  statement {
    sid       = "AllowDeactivateOwnMfaOnlyWithMfa"
    effect    = "Allow"
    actions   = ["iam:DeactivateMFADevice"]
    resources = ["arn:${local.partition}:iam::*:user/$${aws:username}"]

    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }
  }

  statement {
    sid    = "DenyAllExceptListedIfNoMfa"
    effect = "Deny"
    not_actions = [
      "iam:ChangePassword",
      "iam:CreateVirtualMFADevice",
      "iam:EnableMFADevice",
      "iam:GetAccountPasswordPolicy",
      "iam:GetMFADevice",
      "iam:GetUser",
      "iam:ListMFADevices",
      "iam:ListVirtualMFADevices",
      "iam:ResyncMFADevice",
      "sts:GetSessionToken",
    ]
    resources = ["*"]

    # BoolIfExists also catches long-term access keys, where the key is absent.
    condition {
      test     = "BoolIfExists"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["false"]
    }
  }
}

resource "aws_iam_policy" "enforce_mfa" {
  name        = "${var.name_prefix}-enforce-mfa"
  description = "Denies everything except MFA self-service until the user signs in with MFA."
  policy      = data.aws_iam_policy_document.enforce_mfa.json
  tags        = var.tags
}

resource "aws_iam_group" "mfa_enforced" {
  #checkov:skip=CKV2_AWS_14:Users are added to this group by people, not by this baseline. An empty group is expected on day one.
  name = "${var.name_prefix}-mfa-enforced"
}

resource "aws_iam_group_policy_attachment" "enforce_mfa" {
  group      = aws_iam_group.mfa_enforced.name
  policy_arn = aws_iam_policy.enforce_mfa.arn
}

# ---------------------------------------------------------------------------
# Roles: break-glass admin and read-only auditor. Both require recent MFA.
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "assume_with_mfa" {
  statement {
    sid     = "AssumeOnlyWithRecentMfa"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = local.role_trusted_principals
    }

    condition {
      test     = "Bool"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["true"]
    }

    condition {
      test     = "NumericLessThan"
      variable = "aws:MultiFactorAuthAge"
      values   = [tostring(var.mfa_max_age_seconds)]
    }
  }
}

resource "aws_iam_role" "break_glass" {
  name                 = "${var.name_prefix}-break-glass-admin"
  description          = "Emergency administrator access. Requires MFA. Every use triggers the CloudTrail-based alerts and should be reviewed."
  assume_role_policy   = data.aws_iam_policy_document.assume_with_mfa.json
  max_session_duration = var.role_max_session_duration_seconds
  tags                 = merge(var.tags, { "lz:role-purpose" = "break-glass" })
}

resource "aws_iam_role_policy_attachment" "break_glass_admin" {
  #checkov:skip=CKV_AWS_274:A break-glass role exists to hold full admin rights for emergencies. It is guarded by MFA, a short session and alarms.
  role       = aws_iam_role.break_glass.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_role" "auditor" {
  name                 = "${var.name_prefix}-security-auditor"
  description          = "Read-only access to security configuration for auditors and reviewers. Cannot read data."
  assume_role_policy   = data.aws_iam_policy_document.assume_with_mfa.json
  max_session_duration = var.role_max_session_duration_seconds
  tags                 = merge(var.tags, { "lz:role-purpose" = "audit" })
}

resource "aws_iam_role_policy_attachment" "auditor" {
  for_each = toset(local.auditor_policy_names)

  role       = aws_iam_role.auditor.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/${each.value}"
}

# ---------------------------------------------------------------------------
# IAM Access Analyzer (external access findings for this account)
# ---------------------------------------------------------------------------
resource "aws_accessanalyzer_analyzer" "this" {
  count = var.enable_access_analyzer ? 1 : 0

  analyzer_name = "${var.name_prefix}-account-analyzer"
  type          = "ACCOUNT"
  tags          = var.tags
}
