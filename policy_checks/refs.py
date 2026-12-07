"""Extract references (var.x, local.y, aws_thing.name, ...) from expressions."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from .hcl import COMMENTS_KEY, is_expression

_IDENT = r"[A-Za-z_][A-Za-z0-9_-]*"
_VAR = re.compile(rf"(?<![\w.])var\.({_IDENT})")
_LOCAL = re.compile(rf"(?<![\w.])local\.({_IDENT})")
_MODULE = re.compile(rf"(?<![\w.])module\.({_IDENT})(?:\.({_IDENT}))?")
_DATA = re.compile(rf"(?<![\w.])data\.([a-z][a-z0-9_]*)\.({_IDENT})")
_RESOURCE = re.compile(rf"(?<![\w.])([a-z][a-z0-9]*_[a-z0-9_]+)\.({_IDENT})")
# Things that look like "type.name" but are not resource references.
_NOT_RESOURCES = {"each", "count", "path", "self", "terraform", "var", "local", "module", "data"}
# Resource-like prefixes we accept as resource types (provider name + "_").
RESOURCE_PREFIXES = ("aws_",)


@dataclass(frozen=True)
class References:
    variables: frozenset[str]
    locals: frozenset[str]
    modules: frozenset[tuple[str, str | None]]
    data: frozenset[tuple[str, str]]
    resources: frozenset[tuple[str, str]]


def _strip_escapes(expr: str) -> str:
    # "$${aws:username}" is a literal in Terraform, not an interpolation.
    return expr.replace("$${", "")


def references_in(expr: str) -> References:
    """Return every reference that appears inside one expression string."""
    text = _strip_escapes(expr)
    resources = set()
    for rtype, name in _RESOURCE.findall(text):
        if rtype in _NOT_RESOURCES or not rtype.startswith(RESOURCE_PREFIXES):
            continue
        resources.add((rtype, name))
    return References(
        variables=frozenset(_VAR.findall(text)),
        locals=frozenset(_LOCAL.findall(text)),
        modules=frozenset((m, o or None) for m, o in _MODULE.findall(text)),
        data=frozenset(_DATA.findall(text)),
        resources=frozenset(resources),
    )


def iter_expressions(node: Any, where: str = "") -> Iterator[tuple[str, str]]:
    """Yield ``(location, expression)`` for every interpolated string in ``node``."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == COMMENTS_KEY:
                continue
            yield from iter_expressions(value, f"{where}.{key}" if where else key)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from iter_expressions(value, f"{where}[{i}]")
    elif is_expression(node):
        yield where, node


def collect(node: Any) -> References:
    """Union of references across every expression in ``node``."""
    variables: set[str] = set()
    local_names: set[str] = set()
    modules: set[tuple[str, str | None]] = set()
    data: set[tuple[str, str]] = set()
    resources: set[tuple[str, str]] = set()
    for _, expr in iter_expressions(node):
        refs = references_in(expr)
        variables |= refs.variables
        local_names |= refs.locals
        modules |= refs.modules
        data |= refs.data
        resources |= refs.resources
    return References(frozenset(variables), frozenset(local_names), frozenset(modules), frozenset(data), frozenset(resources))
