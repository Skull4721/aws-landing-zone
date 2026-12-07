"""Load Terraform HCL into plain Python structures.

python-hcl2 keeps HCL syntax details in its output: labels and string
literals keep their double quotes, blocks carry an ``__is_block__`` marker and
comments are attached under ``__comments__``. This module turns that into
something easier to query:

* string literals lose their surrounding quotes (``'"abc"'`` -> ``'abc'``)
* expressions keep the ``${...}`` wrapper so callers can tell them apart
* block markers are dropped, comments are kept as a list of strings
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import hcl2

COMMENTS_KEY = "__comments__"


def unquote(value: str) -> str:
    """Strip one pair of surrounding double quotes, if present."""
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    return value


def normalize(node: Any) -> Any:
    """Recursively clean python-hcl2 output (see module docstring)."""
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for key, value in node.items():
            if key == "__is_block__":
                continue
            if key in ("__comments__", "__inline_comments__"):
                comments = out.setdefault(COMMENTS_KEY, [])
                comments.extend(str(c.get("value", "")).strip() if isinstance(c, dict) else str(c).strip() for c in value)
                continue
            out[unquote(key)] = normalize(value)
        return out
    if isinstance(node, list):
        return [normalize(v) for v in node]
    if isinstance(node, str):
        return unquote(node)
    return node


def is_expression(value: Any) -> bool:
    """True when a normalized string contains Terraform interpolation."""
    return isinstance(value, str) and "${" in value.replace("$${", "")


def parse_text(text: str) -> dict[str, Any]:
    """Parse HCL source text into a normalized dict."""
    return normalize(hcl2.loads(text))


def parse_file(path: Path) -> dict[str, Any]:
    """Parse one HCL file into a normalized dict."""
    return parse_text(path.read_text(encoding="utf-8"))


def _labelled(entries: list[dict[str, Any]], depth: int) -> dict[tuple[str, ...], dict[str, Any]]:
    """Flatten ``[{label1: {label2: body}}]`` into ``{(label1, label2): body}``."""
    result: dict[tuple[str, ...], dict[str, Any]] = {}

    def walk(node: dict[str, Any], prefix: tuple[str, ...]) -> None:
        for key, value in node.items():
            if key == COMMENTS_KEY:
                continue
            labels = (*prefix, key)
            if len(labels) == depth:
                result[labels] = value
            elif isinstance(value, dict):
                walk(value, labels)

    for entry in entries:
        walk(entry, ())
    return result


@dataclass
class TestFile:
    """A Terraform native test file (``*.tftest.hcl``)."""

    path: Path
    body: dict[str, Any]

    @property
    def runs(self) -> dict[str, dict[str, Any]]:
        return {k[0]: v for k, v in _labelled(self.body.get("run", []), 1).items()}

    @property
    def file_variables(self) -> dict[str, Any]:
        merged: dict[str, Any] = {}
        for block in self.body.get("variables", []):
            merged.update({k: v for k, v in block.items() if k != COMMENTS_KEY})
        return merged


@dataclass
class Module:
    """All ``*.tf`` files of one directory, merged like Terraform does."""

    path: Path
    resources: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    data: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    variables: dict[str, dict[str, Any]] = field(default_factory=dict)
    outputs: dict[str, dict[str, Any]] = field(default_factory=dict)
    locals: dict[str, Any] = field(default_factory=dict)
    module_calls: dict[str, dict[str, Any]] = field(default_factory=dict)
    terraform_blocks: list[dict[str, Any]] = field(default_factory=list)
    providers: list[dict[str, Any]] = field(default_factory=list)
    tests: list[TestFile] = field(default_factory=list)
    files: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.path.name

    def add_file(self, filename: str, body: dict[str, Any]) -> None:
        self.files[filename] = body
        self.resources.update(_labelled(body.get("resource", []), 2))  # type: ignore[arg-type]
        self.data.update(_labelled(body.get("data", []), 2))  # type: ignore[arg-type]
        self.variables.update({k[0]: v for k, v in _labelled(body.get("variable", []), 1).items()})
        self.outputs.update({k[0]: v for k, v in _labelled(body.get("output", []), 1).items()})
        self.module_calls.update({k[0]: v for k, v in _labelled(body.get("module", []), 1).items()})
        for block in body.get("locals", []):
            self.locals.update({k: v for k, v in block.items() if k != COMMENTS_KEY})
        self.terraform_blocks.extend(body.get("terraform", []))
        self.providers.extend(body.get("provider", []))

    def resources_of_type(self, rtype: str) -> dict[str, dict[str, Any]]:
        return {name: body for (t, name), body in self.resources.items() if t == rtype}


def load_module(path: Path) -> Module:
    """Load every ``*.tf`` file in ``path`` and its ``tests/*.tftest.hcl`` files."""
    module = Module(path=path)
    for tf in sorted(path.glob("*.tf")):
        module.add_file(tf.name, parse_file(tf))
    for test in sorted(path.glob("tests/*.tftest.hcl")):
        module.tests.append(TestFile(path=test, body=parse_file(test)))
    return module


def find_module_dirs(root: Path) -> list[Path]:
    """Directories under ``root`` that contain ``*.tf`` files (skipping .terraform)."""
    dirs = {
        tf.parent for tf in root.rglob("*.tf") if ".terraform" not in tf.parts and "tests" not in tf.relative_to(root).parts[:-1]
    }
    return sorted(dirs)
