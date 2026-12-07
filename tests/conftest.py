from __future__ import annotations

import textwrap
from collections.abc import Callable
from pathlib import Path

import pytest

from policy_checks.hcl import Module, load_module

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def make_module(tmp_path: Path) -> Callable[..., Module]:
    """Write HCL snippets into a temp module directory and load it."""

    def _make(files: dict[str, str], name: str = "mod", readme: bool = True) -> Module:
        module_dir = tmp_path / name
        module_dir.mkdir(parents=True, exist_ok=True)
        for filename, content in files.items():
            target = module_dir / filename
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(textwrap.dedent(content), encoding="utf-8")
        if readme:
            (module_dir / "README.md").write_text("# mod\n", encoding="utf-8")
        return load_module(module_dir)

    return _make
