"""Policy tests against the real modules and environments in this repo."""

from __future__ import annotations

import pytest

from policy_checks import rules
from policy_checks.hcl import load_module

from .conftest import REPO_ROOT

MODULE_DIRS = sorted(p for p in (REPO_ROOT / "modules").iterdir() if p.is_dir())
ENV_DIRS = sorted(p for p in (REPO_ROOT / "environments").iterdir() if p.is_dir())
EXPECTED_MODULES = {"account-guardrails", "alerting", "baseline-iam", "detection", "logging", "network"}


def test_all_expected_modules_exist() -> None:
    assert {p.name for p in MODULE_DIRS} == EXPECTED_MODULES


def test_repo_has_no_policy_findings() -> None:
    findings = rules.run_all(REPO_ROOT)
    assert findings == [], "\n".join(str(f) for f in findings)


@pytest.mark.parametrize("module_dir", MODULE_DIRS, ids=lambda p: p.name)
def test_every_module_has_standard_files_and_native_tests(module_dir) -> None:
    for filename in ("main.tf", "variables.tf", "outputs.tf", "versions.tf", "README.md"):
        assert (module_dir / filename).is_file(), f"{module_dir.name} is missing {filename}"
    assert list(module_dir.glob("tests/*.tftest.hcl")), f"{module_dir.name} has no native tests"


@pytest.mark.parametrize("module_dir", MODULE_DIRS, ids=lambda p: p.name)
def test_native_tests_use_mock_provider_and_plan_only(module_dir) -> None:
    module = load_module(module_dir)
    for test in module.tests:
        assert "aws" in {k for block in test.body.get("mock_provider", []) for k in block}
        for name, run in test.runs.items():
            assert run.get("command") == "plan", f"{test.path.name}: run {name} must use command = plan"


def _module_args(env_name: str, module_name: str) -> dict:
    return load_module(REPO_ROOT / "environments" / env_name).module_calls[module_name]


def test_dev_keeps_nat_off_and_can_be_torn_down() -> None:
    assert _module_args("dev", "network")["enable_nat_gateway"] is False
    assert _module_args("dev", "logging")["force_destroy"] is True


def test_prod_has_nat_long_retention_and_deletion_protection() -> None:
    logging_args = _module_args("prod", "logging")
    assert _module_args("prod", "network")["enable_nat_gateway"] is True
    assert logging_args["force_destroy"] is False
    assert logging_args["cloudwatch_log_retention_days"] >= 365
    assert logging_args["log_deletion_exempt_principal_arns"]
    assert _module_args("prod", "alerting")["kms_deletion_window_in_days"] == 30


@pytest.mark.parametrize("env_dir", ENV_DIRS, ids=lambda p: p.name)
def test_environments_use_s3_backend_with_native_locking(env_dir) -> None:
    env = load_module(env_dir)
    backends = [b for block in env.terraform_blocks for b in block.get("backend", [])]
    assert len(backends) == 1 and "s3" in backends[0]
    s3 = backends[0]["s3"]
    assert s3.get("use_lockfile") is True
    assert "bucket" not in s3, "backend must stay a partial config (no account-specific values committed)"


@pytest.mark.parametrize("env_dir", ENV_DIRS, ids=lambda p: p.name)
def test_environments_wire_every_module(env_dir) -> None:
    env = load_module(env_dir)
    sources = {call["source"].rsplit("/", 1)[-1] for call in env.module_calls.values()}
    assert sources == EXPECTED_MODULES


def test_logging_bucket_policy_has_tls_and_encryption_denies() -> None:
    logging_module = load_module(REPO_ROOT / "modules" / "logging")
    statements = logging_module.data[("aws_iam_policy_document", "logs")]["statement"]
    sids = {s["sid"]: s for s in statements}
    tls = sids["DenyInsecureTransport"]
    assert tls["effect"] == "Deny" and tls["condition"][0]["variable"] == "aws:SecureTransport"
    enc = sids["DenyNonKmsEncryptedUploads"]
    assert enc["effect"] == "Deny" and enc["condition"][0]["values"] == ["aws:kms"]


def test_mfa_policy_denies_everything_without_mfa() -> None:
    iam = load_module(REPO_ROOT / "modules" / "baseline-iam")
    statements = iam.data[("aws_iam_policy_document", "enforce_mfa")]["statement"]
    deny = next(s for s in statements if s["sid"] == "DenyAllExceptListedIfNoMfa")
    assert deny["effect"] == "Deny" and deny["resources"] == ["*"]
    assert deny["condition"][0] == {"test": "BoolIfExists", "variable": "aws:MultiFactorAuthPresent", "values": ["false"]}
    assert "iam:CreateUser" not in deny["not_actions"]


def test_network_default_security_group_has_no_rules() -> None:
    network = load_module(REPO_ROOT / "modules" / "network")
    sg = network.resources[("aws_default_security_group", "this")]
    assert "ingress" not in sg and "egress" not in sg
