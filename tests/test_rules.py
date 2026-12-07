"""Unit tests for each policy rule, using small HCL fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from policy_checks import rules
from policy_checks.__main__ import main
from policy_checks.hcl import find_module_dirs, normalize, parse_text, unquote
from policy_checks.refs import references_in

SECURE_BUCKET = """
resource "aws_s3_bucket" "b" {
  bucket = "example"
}
resource "aws_s3_bucket_server_side_encryption_configuration" "b" {
  bucket = aws_s3_bucket.b.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}
resource "aws_s3_bucket_public_access_block" "b" {
  bucket                  = aws_s3_bucket.b.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_versioning" "b" {
  bucket = aws_s3_bucket.b.id
  versioning_configuration {
    status = "Enabled"
  }
}
"""


def rule_ids(findings: list[rules.Finding]) -> set[str]:
    return {f.rule for f in findings}


# --- hcl helpers -----------------------------------------------------------
def test_unquote_only_strips_matching_quotes() -> None:
    assert unquote('"abc"') == "abc"
    assert unquote("abc") == "abc"
    assert unquote('"') == '"'


def test_normalize_drops_block_markers_and_keeps_comments() -> None:
    raw = {'"x"': {"a": '"b"', "__is_block__": True, "__comments__": [{"value": "checkov:skip=X:y"}]}}
    assert normalize(raw) == {"x": {"a": "b", "__comments__": ["checkov:skip=X:y"]}}


def test_find_module_dirs_skips_tests_and_dot_terraform(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "main.tf").write_text("")
    (tmp_path / "a" / ".terraform").mkdir()
    (tmp_path / "a" / ".terraform" / "x.tf").write_text("")
    assert find_module_dirs(tmp_path) == [tmp_path / "a"]


# --- references --------------------------------------------------------------
def test_references_ignore_escaped_iam_variables_and_data_prefix() -> None:
    refs = references_in("${data.aws_iam_policy_document.p.json} arn:aws:iam::*:user/$${aws:username}")
    assert refs.data == {("aws_iam_policy_document", "p")}
    assert refs.resources == set()


def test_references_find_vars_locals_modules_resources() -> None:
    refs = references_in("${var.a}-${local.b}-${module.m.out}-${aws_s3_bucket.logs.arn}-${each.key}")
    assert refs.variables == {"a"}
    assert refs.locals == {"b"}
    assert refs.modules == {("m", "out")}
    assert refs.resources == {("aws_s3_bucket", "logs")}


# --- S3 ----------------------------------------------------------------------
def test_secure_bucket_passes(make_module) -> None:
    assert rules.check_s3_buckets(make_module({"main.tf": SECURE_BUCKET})) == []


def test_bucket_without_encryption_or_pab_fails(make_module) -> None:
    module = make_module({"main.tf": 'resource "aws_s3_bucket" "naked" {\n  bucket = "x"\n}\n'})
    assert rule_ids(rules.check_s3_buckets(module)) == {"s3-encryption", "s3-public-access-block", "s3-versioning"}


def test_partial_public_access_block_is_reported(make_module) -> None:
    module = make_module({"main.tf": SECURE_BUCKET.replace("restrict_public_buckets = true", "restrict_public_buckets = false")})
    findings = rules.check_s3_buckets(module)
    assert len(findings) == 1 and "restrict_public_buckets" in findings[0].message


def test_controls_for_another_bucket_do_not_count(make_module) -> None:
    module = make_module({"main.tf": SECURE_BUCKET + 'resource "aws_s3_bucket" "other" {\n  bucket = "y"\n}\n'})
    findings = rules.check_s3_buckets(module)
    assert {f.location.rsplit(":", 1)[-1] for f in findings} == {"aws_s3_bucket.other"}


# --- SSH ---------------------------------------------------------------------
@pytest.mark.parametrize(
    ("snippet", "expected"),
    [
        ('ingress {\n from_port = 22\n to_port = 22\n protocol = "tcp"\n cidr_blocks = ["0.0.0.0/0"]\n}', 1),
        ('ingress {\n from_port = 0\n to_port = 1024\n protocol = "tcp"\n cidr_blocks = ["0.0.0.0/0"]\n}', 1),
        ('ingress {\n from_port = 0\n to_port = 0\n protocol = "-1"\n ipv6_cidr_blocks = ["::/0"]\n}', 1),
        ('ingress {\n from_port = 443\n to_port = 443\n protocol = "tcp"\n cidr_blocks = ["0.0.0.0/0"]\n}', 0),
        ('ingress {\n from_port = 22\n to_port = 22\n protocol = "tcp"\n cidr_blocks = ["10.0.0.0/8"]\n}', 0),
        ('ingress {\n from_port = var.p\n to_port = var.p\n protocol = "tcp"\n cidr_blocks = ["0.0.0.0/0"]\n}', 1),
    ],
)
def test_security_group_inline_ingress(make_module, snippet: str, expected: int) -> None:
    module = make_module({"main.tf": f'resource "aws_security_group" "sg" {{\n{snippet}\n}}\n'})
    assert len(rules.check_no_open_ssh(module)) == expected


def test_standalone_rule_resources(make_module) -> None:
    module = make_module(
        {
            "main.tf": """
            resource "aws_security_group_rule" "ssh" {
              type        = "ingress"
              from_port   = 22
              to_port     = 22
              protocol    = "tcp"
              cidr_blocks = ["0.0.0.0/0"]
            }
            resource "aws_security_group_rule" "egress" {
              type        = "egress"
              from_port   = 0
              to_port     = 0
              protocol    = "-1"
              cidr_blocks = ["0.0.0.0/0"]
            }
            resource "aws_vpc_security_group_ingress_rule" "v" {
              cidr_ipv6   = "::/0"
              from_port   = 20
              to_port     = 25
              ip_protocol = "tcp"
            }
            """
        }
    )
    assert len(rules.check_no_open_ssh(module)) == 2


# --- CloudTrail, KMS, log groups, IAM -----------------------------------------
def test_weak_cloudtrail_is_reported(make_module) -> None:
    module = make_module({"main.tf": 'resource "aws_cloudtrail" "t" {\n  is_multi_region_trail = false\n}\n'})
    messages = " ".join(f.message for f in rules.check_cloudtrail(module))
    for expected in ("is_multi_region_trail", "enable_log_file_validation", "KMS", "CloudWatch"):
        assert expected in messages


def test_kms_rotation_and_log_group_rules(make_module) -> None:
    module = make_module(
        {
            "main.tf": """
            resource "aws_kms_key" "k" {
              description = "x"
            }
            resource "aws_cloudwatch_log_group" "g" {
              name = "x"
            }
            """
        }
    )
    assert rule_ids(rules.check_kms_rotation(module)) == {"kms-rotation"}
    assert rule_ids(rules.check_log_groups(module)) == {"log-group-encryption", "log-group-retention"}


def test_access_keys_are_banned(make_module) -> None:
    module = make_module({"main.tf": 'resource "aws_iam_access_key" "k" {\n  user = "bob"\n}\n'})
    assert rule_ids(rules.check_no_long_lived_credentials(module)) == {"no-long-lived-credentials"}


def test_checkov_skip_needs_reason(make_module) -> None:
    module = make_module(
        {
            "main.tf": """
            resource "aws_s3_bucket" "a" {
              #checkov:skip=CKV_AWS_18
              bucket = "a"
            }
            resource "aws_s3_bucket" "b" {
              #checkov:skip=CKV_AWS_18:This bucket is the access log target itself.
              bucket = "b"
            }
            """
        }
    )
    findings = rules.check_checkov_skips(module)
    assert len(findings) == 1 and "CKV_AWS_18" in findings[0].message


# --- docs and versions --------------------------------------------------------
def test_module_docs_rules(make_module) -> None:
    module = make_module(
        {"variables.tf": 'variable "x" {}\n', "outputs.tf": 'output "y" {\n  value = 1\n}\n'},
        readme=False,
    )
    assert rule_ids(rules.check_module_docs(module)) == {
        "module-readme",
        "variable-description",
        "variable-type",
        "output-description",
    }


def test_version_constraints(make_module) -> None:
    assert len(rules.check_version_constraints(make_module({"main.tf": ""}))) == 2


# --- references ----------------------------------------------------------------
def test_undeclared_references_are_reported(make_module) -> None:
    module = make_module(
        {
            "main.tf": """
            resource "aws_sns_topic" "t" {
              name = "${var.missing}-${local.nope}"
              kms_master_key_id = aws_kms_key.ghost.arn
              policy = data.aws_iam_policy_document.ghost.json
              tags = module.ghost.tags
            }
            """
        }
    )
    assert rule_ids(rules.check_references(module)) == {
        "undeclared-variable",
        "undeclared-local",
        "unknown-resource",
        "unknown-data",
        "unknown-module",
    }


def test_unused_declarations(make_module) -> None:
    module = make_module(
        {
            "main.tf": """
            variable "used" {
              type = string
            }
            variable "unused" {
              type = string
            }
            locals {
              l = 1
            }
            data "aws_region" "current" {}
            resource "aws_sns_topic" "t" {
              name = var.used
            }
            """
        }
    )
    assert rule_ids(rules.check_unused_declarations(module)) == {"unused-variable", "unused-local", "unused-data"}


def test_module_call_wiring(make_module) -> None:
    make_module(
        {
            "variables.tf": 'variable "req" {\n  type = string\n}\nvariable "opt" {\n  type = string\n  default = "x"\n}\n',
            "outputs.tf": 'output "out" {\n  value = var.req\n}\n',
        },
        name="child",
    )
    root = make_module(
        {
            "main.tf": """
            module "c" {
              source = "../child"
              bogus  = 1
            }
            module "missing" {
              source = "../nowhere"
            }
            module "registry" {
              source  = "terraform-aws-modules/vpc/aws"
              version = "5.0.0"
            }
            output "o" {
              value = module.c.not_an_output
            }
            """
        },
        name="root",
    )
    assert rule_ids(rules.check_module_calls(root)) == {
        "module-input-missing",
        "module-input-unknown",
        "module-source",
        "unknown-module-output",
    }


def test_native_test_files_are_checked(make_module) -> None:
    module = make_module(
        {
            "main.tf": 'variable "a" {\n  type = string\n}\nresource "aws_sns_topic" "t" {\n  name = var.a\n}\n',
            "tests/x.tftest.hcl": """
            mock_provider "aws" {}
            variables {
              a     = "x"
              ghost = "y"
            }
            run "ok" {
              command = plan
              assert {
                condition     = aws_sns_topic.t.name == var.a
                error_message = "e"
              }
            }
            run "bad" {
              command = plan
              variables {
                nope = 1
              }
              assert {
                condition     = aws_sns_topic.missing.name == var.zzz
                error_message = "e"
              }
            }
            run "empty" {
              command = plan
            }
            """,
        }
    )
    findings = rules.check_tests(module)
    assert rule_ids(findings) == {"test-variable", "test-reference", "test-empty-run"}
    assert len([f for f in findings if f.rule == "test-variable"]) == 2
    assert len([f for f in findings if f.rule == "test-reference"]) == 2


def test_finding_str_and_true_literal() -> None:
    assert str(rules.Finding("r", "loc", "msg")) == "[r] loc: msg"
    assert rules.is_true_literal(True) and not rules.is_true_literal("${var.x}")


def test_parse_text_roundtrip() -> None:
    body = parse_text('variable "x" {\n  type = string\n  description = "d"\n}\n')
    assert body["variable"][0]["x"]["description"] == "d"


def test_cli_exit_codes(make_module, tmp_path: Path, capsys) -> None:
    make_module({"main.tf": 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n'}, name="modules/bad", readme=False)
    assert main([str(tmp_path)]) == 1
    assert "finding(s)" in capsys.readouterr().out
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main([str(empty)]) == 0
