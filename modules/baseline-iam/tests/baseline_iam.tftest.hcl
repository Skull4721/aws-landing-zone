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

  mock_data "aws_iam_policy_document" {
    override_during = plan
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
}

variables {
  name_prefix = "lz-test"
}

run "password_policy_meets_cis_length" {
  command = plan

  assert {
    condition     = aws_iam_account_password_policy.this.minimum_password_length >= 14
    error_message = "Password minimum length must be at least 14."
  }

  assert {
    condition = alltrue([
      aws_iam_account_password_policy.this.require_lowercase_characters,
      aws_iam_account_password_policy.this.require_uppercase_characters,
      aws_iam_account_password_policy.this.require_numbers,
      aws_iam_account_password_policy.this.require_symbols,
    ])
    error_message = "Password policy must require all four character classes."
  }

  assert {
    condition     = aws_iam_account_password_policy.this.password_reuse_prevention == 24
    error_message = "Password reuse prevention should remember 24 passwords by default."
  }
}

run "rejects_short_password_length" {
  command = plan

  variables {
    password_minimum_length = 8
  }

  expect_failures = [var.password_minimum_length]
}

run "mfa_group_gets_enforcement_policy" {
  command = plan

  assert {
    condition     = aws_iam_group.mfa_enforced.name == "lz-test-mfa-enforced"
    error_message = "MFA group name should be <prefix>-mfa-enforced."
  }

  assert {
    condition     = aws_iam_group_policy_attachment.enforce_mfa.group == "lz-test-mfa-enforced"
    error_message = "The MFA enforcement policy must be attached to the MFA group."
  }
}

run "roles_have_short_sessions_and_expected_policies" {
  command = plan

  assert {
    condition     = aws_iam_role.break_glass.max_session_duration == 3600
    error_message = "Break-glass sessions should default to one hour."
  }

  assert {
    condition     = aws_iam_role_policy_attachment.break_glass_admin.policy_arn == "arn:aws:iam::aws:policy/AdministratorAccess"
    error_message = "The break-glass role should hold AdministratorAccess."
  }

  assert {
    condition = toset([for a in aws_iam_role_policy_attachment.auditor : a.policy_arn]) == toset([
      "arn:aws:iam::aws:policy/SecurityAudit",
      "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess",
    ])
    error_message = "The auditor role must only get SecurityAudit and ViewOnlyAccess (no data access)."
  }
}

run "access_analyzer_on_by_default" {
  command = plan

  assert {
    condition     = length(aws_accessanalyzer_analyzer.this) == 1 && aws_accessanalyzer_analyzer.this[0].type == "ACCOUNT"
    error_message = "An account-level Access Analyzer should be created by default."
  }
}

run "access_analyzer_can_be_disabled" {
  command = plan

  variables {
    enable_access_analyzer = false
  }

  assert {
    condition     = length(aws_accessanalyzer_analyzer.this) == 0
    error_message = "No analyzer should be created when disabled."
  }
}

run "rejects_non_arn_trusted_principal" {
  command = plan

  variables {
    trusted_principal_arns = ["alice"]
  }

  expect_failures = [var.trusted_principal_arns]
}
