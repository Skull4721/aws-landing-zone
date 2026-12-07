"""Command line entry point: ``python -m policy_checks [repo_root]``."""

from __future__ import annotations

import sys
from pathlib import Path

from .rules import run_all


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    root = Path(args[0]) if args else Path.cwd()
    findings = run_all(root)
    for finding in sorted(findings):
        print(finding)
    print(f"{len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
