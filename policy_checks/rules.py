"""Policy and consistency rules for the Terraform code in this repo.

Every rule is a pure function: it takes a parsed :class:`Module` (or a set of
them) and returns a list of :class:`Finding`. Nothing here touches AWS or the
network, so the rules run in milliseconds on any machine.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .hcl import COMMENTS_KEY, Module, is_expression, load_module
from .refs import collect, iter_expressions, references_in

OPEN_CIDRS = {"0.0.0.0/0", "::/0"}
SSH_PORT = 22
MODULE_META_ARGS = {"source", "version", "providers", "depends_on", "count", "for_each", COMMENTS_KEY}
MIN_SKIP_REASON_LENGTH = 15


@dataclass(frozen=True, order=True)
class Finding:
    rule: str
    location: str
    message: str

    def __str__(self) -> str:
        return f"[{self.rule}] {self.location}: {self.message}"


def _loc(module: Module, *parts: str) -> str:
    return ":".join([str(module.path), *parts])


def _refers_to(value: Any, rtype: str, name: str) -> bool:
    return isinstance(value, str) and (rtype, name) in references_in(value).resources


def _blocks(body: dict[str, Any], key: str) -> list[dict[str, Any]]:
    value = body.get(key, [])
    if isinstance(value, dict):
        return [value]
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


# ---------------------------------------------------------------------------
# Module hygiene
# ---------------------------------------------------------------------------
def check_module_docs(module: Module) -> list[Finding]:
    """Reusable modules need a README and documented, typed inputs/outputs."""
    findings: list[Finding] = []
    if not (module.path / "README.md").is_file():
        findings.append(Finding("module-readme", str(module.path), "module has no README.md"))
    for name, body in module.variables.items():
        if not str(body.get("description", "")).strip():
            findings.append(Finding("variable-description", _loc(module, f"var.{name}"), "variable has no description"))
        if "type" not in body:
            findings.append(Finding("variable-type", _loc(module, f"var.{name}"), "variable has no type constraint"))
    for name, body in module.outputs.items():
        if not str(body.get("description", "")).strip():
            findings.append(Finding("output-description", _loc(module, f"output.{name}"), "output has no description"))
    return findings


def check_version_constraints(module: Module) -> list[Finding]:
    """Every module pins Terraform and the AWS provider."""
    has_required_version = any("required_version" in b for b in module.terraform_blocks)
    has_aws_provider = any("aws" in rp for b in module.terraform_blocks for rp in _blocks(b, "required_providers"))
    findings = []
    if not has_required_version:
        findings.append(Finding("versions", str(module.path), "terraform block has no required_version"))
    if not has_aws_provider:
        findings.append(Finding("versions", str(module.path), "required_providers does not pin hashicorp/aws"))
    return findings


# ---------------------------------------------------------------------------
# Security policy
# ---------------------------------------------------------------------------
def check_s3_buckets(module: Module) -> list[Finding]:
    """Every bucket gets default encryption, a full public access block and versioning."""
    findings: list[Finding] = []
    sse = module.resources_of_type("aws_s3_bucket_server_side_encryption_configuration")
    pabs = module.resources_of_type("aws_s3_bucket_public_access_block")
    versioning = module.resources_of_type("aws_s3_bucket_versioning")
    pab_flags = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")

    for bucket in module.resources_of_type("aws_s3_bucket"):
        where = _loc(module, f"aws_s3_bucket.{bucket}")
        if not any(_refers_to(b.get("bucket"), "aws_s3_bucket", bucket) for b in sse.values()):
            findings.append(Finding("s3-encryption", where, "bucket has no server-side encryption configuration"))

        matching_pabs = [p for p in pabs.values() if _refers_to(p.get("bucket"), "aws_s3_bucket", bucket)]
        if not matching_pabs:
            findings.append(Finding("s3-public-access-block", where, "bucket has no public access block"))
        for pab in matching_pabs:
            off = [flag for flag in pab_flags if pab.get(flag) is not True]
            if off:
                findings.append(
                    Finding("s3-public-access-block", where, f"public access block does not enable: {', '.join(off)}")
                )

        enabled = [
            v
            for v in versioning.values()
            if _refers_to(v.get("bucket"), "aws_s3_bucket", bucket)
            and any(c.get("status") == "Enabled" for c in _blocks(v, "versioning_configuration"))
        ]
        if not enabled:
            findings.append(Finding("s3-versioning", where, "bucket versioning is not enabled"))
    return findings


def _covers_port(from_port: Any, to_port: Any, protocol: Any, port: int) -> bool | None:
    """True/False when the rule does/doesn't include ``port``; None when it can't be known."""
    if str(protocol).lower() in {"-1", "all"}:
        return True
    if isinstance(from_port, int) and isinstance(to_port, int):
        return from_port <= port <= to_port
    return None


def _open_ingress(cidrs: Iterable[Any]) -> bool:
    return any(c in OPEN_CIDRS for c in cidrs)


def check_no_open_ssh(module: Module) -> list[Finding]:
    """No security group rule may allow 0.0.0.0/0 or ::/0 on port 22."""
    candidates: list[tuple[str, dict[str, Any], list[Any], Any]] = []

    for name, body in module.resources_of_type("aws_security_group").items():
        for i, rule in enumerate(_blocks(body, "ingress")):
            cidrs = list(rule.get("cidr_blocks", [])) + list(rule.get("ipv6_cidr_blocks", []))
            candidates.append((f"aws_security_group.{name}.ingress[{i}]", rule, cidrs, rule.get("protocol")))

    for name, body in module.resources_of_type("aws_security_group_rule").items():
        if body.get("type") == "ingress":
            cidrs = list(body.get("cidr_blocks", [])) + list(body.get("ipv6_cidr_blocks", []))
            candidates.append((f"aws_security_group_rule.{name}", body, cidrs, body.get("protocol")))

    for name, body in module.resources_of_type("aws_vpc_security_group_ingress_rule").items():
        cidrs = [body.get("cidr_ipv4"), body.get("cidr_ipv6")]
        candidates.append((f"aws_vpc_security_group_ingress_rule.{name}", body, cidrs, body.get("ip_protocol")))

    findings = []
    for address, rule, cidrs, protocol in candidates:
        if not _open_ingress(cidrs):
            continue
        covered = _covers_port(rule.get("from_port"), rule.get("to_port"), protocol, SSH_PORT)
        if covered is None:
            findings.append(
                Finding(
                    "no-open-ssh", _loc(module, address), "open-to-the-world ingress with ports that cannot be checked statically"
                )
            )
        elif covered:
            findings.append(Finding("no-open-ssh", _loc(module, address), "allows SSH (22) from 0.0.0.0/0 or ::/0"))
    return findings


def check_cloudtrail(module: Module) -> list[Finding]:
    findings = []
    required = {"is_multi_region_trail": True, "enable_log_file_validation": True, "include_global_service_events": True}
    for name, body in module.resources_of_type("aws_cloudtrail").items():
        where = _loc(module, f"aws_cloudtrail.{name}")
        for attr, expected in required.items():
            if body.get(attr) is not expected:
                findings.append(Finding("cloudtrail", where, f"{attr} must be {str(expected).lower()}"))
        if not body.get("kms_key_id"):
            findings.append(Finding("cloudtrail", where, "trail is not encrypted with a KMS key"))
        if not body.get("cloud_watch_logs_group_arn"):
            findings.append(Finding("cloudtrail", where, "trail is not sent to CloudWatch Logs"))
    return findings


def check_kms_rotation(module: Module) -> list[Finding]:
    return [
        Finding("kms-rotation", _loc(module, f"aws_kms_key.{name}"), "enable_key_rotation must be true")
        for name, body in module.resources_of_type("aws_kms_key").items()
        if body.get("enable_key_rotation") is not True
    ]


def check_log_groups(module: Module) -> list[Finding]:
    findings = []
    for name, body in module.resources_of_type("aws_cloudwatch_log_group").items():
        where = _loc(module, f"aws_cloudwatch_log_group.{name}")
        if not body.get("kms_key_id"):
            findings.append(Finding("log-group-encryption", where, "log group is not KMS-encrypted"))
        if body.get("retention_in_days") in (None, 0):
            findings.append(Finding("log-group-retention", where, "log group keeps logs forever (no retention set)"))
    return findings


def check_no_long_lived_credentials(module: Module) -> list[Finding]:
    """A baseline should never mint IAM users' access keys or passwords."""
    banned = ("aws_iam_access_key", "aws_iam_user_login_profile")
    return [
        Finding("no-long-lived-credentials", _loc(module, f"{rtype}.{name}"), "creates long-lived IAM credentials")
        for (rtype, name) in module.resources
        if rtype in banned
    ]


def _comments(node: Any) -> Iterable[str]:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == COMMENTS_KEY:
                yield from value
            else:
                yield from _comments(value)
    elif isinstance(node, list):
        for value in node:
            yield from _comments(value)


def check_checkov_skips(module: Module) -> list[Finding]:
    """Every ``checkov:skip=ID:reason`` comment needs a real justification."""
    findings = []
    for filename, body in module.files.items():
        for comment in _comments(body):
            text = comment.lstrip("#/ ").strip()
            if not text.startswith("checkov:skip="):
                continue
            _, _, rest = text.partition("=")
            check_id, _, reason = rest.partition(":")
            if len(reason.strip()) < MIN_SKIP_REASON_LENGTH:
                findings.append(
                    Finding("checkov-skip-reason", _loc(module, filename), f"skip of {check_id} has no real justification")
                )
    return findings


# ---------------------------------------------------------------------------
# Reference integrity (a light-weight stand-in for `terraform validate`)
# ---------------------------------------------------------------------------
def _module_body(module: Module) -> dict[str, Any]:
    return {
        "resource": module.resources,
        "data": module.data,
        "variable": module.variables,
        "output": module.outputs,
        "locals": module.locals,
        "module": module.module_calls,
        "provider": {str(i): p for i, p in enumerate(module.providers)},
    }


def _flatten_keys(body: dict[str, Any]) -> dict[str, Any]:
    # Tuple keys are not valid for iter_expressions' path strings.
    return {section: {".".join(k) if isinstance(k, tuple) else k: v for k, v in items.items()} for section, items in body.items()}


def check_references(module: Module) -> list[Finding]:
    """Every var/local/resource/data/module reference must point at a declaration."""
    findings: list[Finding] = []
    declared_resources = set(module.resources)
    declared_data = set(module.data)

    for where, expr in iter_expressions(_flatten_keys(_module_body(module))):
        refs = references_in(expr)
        loc = _loc(module, where)
        findings += [
            Finding("undeclared-variable", loc, f"var.{v} is not declared") for v in refs.variables - set(module.variables)
        ]
        findings += [Finding("undeclared-local", loc, f"local.{v} is not declared") for v in refs.locals - set(module.locals)]
        findings += [Finding("unknown-resource", loc, f"{t}.{n} is not declared") for t, n in refs.resources - declared_resources]
        findings += [Finding("unknown-data", loc, f"data.{t}.{n} is not declared") for t, n in refs.data - declared_data]
        findings += [
            Finding("unknown-module", loc, f"module.{m} is not declared") for m, _ in refs.modules if m not in module.module_calls
        ]
    return sorted(set(findings))


def check_unused_declarations(module: Module) -> list[Finding]:
    """Mirror tflint's terraform_unused_declarations rule."""
    used = collect(_flatten_keys(_module_body(module)))
    findings = [
        Finding("unused-variable", _loc(module, f"var.{v}"), "variable is declared but never used")
        for v in sorted(set(module.variables) - used.variables)
    ]
    findings += [
        Finding("unused-local", _loc(module, f"local.{v}"), "local is declared but never used")
        for v in sorted(set(module.locals) - used.locals)
    ]
    findings += [
        Finding("unused-data", _loc(module, f"data.{t}.{n}"), "data source is declared but never used")
        for t, n in sorted(set(module.data) - used.data)
    ]
    return findings


def _local_source(module: Module, call: dict[str, Any]) -> Path | None:
    source = call.get("source")
    if isinstance(source, str) and source.startswith(("./", "../")):
        return (module.path / source).resolve()
    return None


def check_module_calls(module: Module, loader: Callable[[Path], Module] = load_module) -> list[Finding]:
    """Module calls must wire every required input, no unknown inputs, and only real outputs."""
    findings: list[Finding] = []
    targets: dict[str, Module] = {}

    for name, call in module.module_calls.items():
        where = _loc(module, f"module.{name}")
        source = _local_source(module, call)
        if source is None:
            continue
        if not source.is_dir():
            findings.append(Finding("module-source", where, f"source directory {call.get('source')} does not exist"))
            continue
        target = loader(source)
        targets[name] = target
        given = {k for k in call if k not in MODULE_META_ARGS}
        required = {v for v, body in target.variables.items() if "default" not in body}
        findings += [Finding("module-input-missing", where, f"required input {v} is not set") for v in sorted(required - given)]
        findings += [
            Finding("module-input-unknown", where, f"{v} is not a variable of {target.name}")
            for v in sorted(given - set(target.variables))
        ]

    for where, expr in iter_expressions(_flatten_keys(_module_body(module))):
        for mod_name, output in references_in(expr).modules:
            target = targets.get(mod_name)
            if target is not None and output is not None and output not in target.outputs:
                findings.append(
                    Finding("unknown-module-output", _loc(module, where), f"module.{mod_name}.{output} is not an output")
                )
    return sorted(set(findings))


def check_tests(module: Module) -> list[Finding]:
    """Native tests may only set declared variables and reference real addresses."""
    findings: list[Finding] = []
    declared_vars = set(module.variables)

    for test in module.tests:
        loc_base = str(test.path)
        for v in sorted(set(test.file_variables) - declared_vars):
            findings.append(Finding("test-variable", loc_base, f"variables block sets undeclared {v}"))

        for run_name, run in test.runs.items():
            loc = f"{loc_base}:run.{run_name}"
            for block in _blocks(run, "variables"):
                for v in sorted(set(block) - declared_vars - {COMMENTS_KEY}):
                    findings.append(Finding("test-variable", loc, f"run sets undeclared variable {v}"))
            if not any(_blocks(run, "assert")) and not run.get("expect_failures"):
                findings.append(Finding("test-empty-run", loc, "run has neither assertions nor expect_failures"))

        for where, expr in iter_expressions(test.body):
            refs = references_in(expr)
            loc = f"{loc_base}:{where}"
            findings += [Finding("test-reference", loc, f"var.{v} is not declared") for v in refs.variables - declared_vars]
            findings += [
                Finding("test-reference", loc, f"{t}.{n} is not a resource in the module")
                for t, n in refs.resources - set(module.resources)
                # mock_data/mock_resource labels are types, not addresses.
                if not where.startswith(("mock_provider",))
            ]
    return sorted(set(findings))


MODULE_RULES: tuple[Callable[[Module], list[Finding]], ...] = (
    check_s3_buckets,
    check_no_open_ssh,
    check_cloudtrail,
    check_kms_rotation,
    check_log_groups,
    check_no_long_lived_credentials,
    check_checkov_skips,
    check_references,
    check_unused_declarations,
    check_version_constraints,
    check_tests,
)


def run_all(root: Path) -> list[Finding]:
    """Run every rule against ``root/modules/*`` and ``root/environments/*``."""
    findings: list[Finding] = []
    for module_dir in sorted((root / "modules").glob("*/")):
        module = load_module(module_dir)
        findings += check_module_docs(module)
        for rule in MODULE_RULES:
            findings += rule(module)
    for env_dir in sorted((root / "environments").glob("*/")):
        env = load_module(env_dir)
        for rule in MODULE_RULES:
            findings += rule(env)
        findings += check_module_calls(env)
    return findings


def is_true_literal(value: Any) -> bool:
    """Helper for callers: a literal ``true`` (not an expression that might be)."""
    return value is True and not is_expression(value)
