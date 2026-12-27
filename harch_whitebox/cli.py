
"""CLI entry point."""
from __future__ import annotations

import argparse

from .pipeline import audit_to_file


def main() -> int:
    ap = argparse.ArgumentParser(prog="harch-whitebox")
    sub = ap.add_subparsers(dest="cmd", required=True)
    audit = sub.add_parser("audit")
    audit.add_argument("--target", default="src")
    audit.add_argument("--config", default="configs/audit.example.yaml")
    audit.add_argument("--out", default="audit-report.md")
    args = ap.parse_args()

    result = audit_to_file(args.target, args.out)
    print(f"audit complete: {len(result.findings)} findings -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
