"""Command-line interface for remmap-container-audit."""

from __future__ import annotations

import argparse
from pathlib import Path

from remmap_container_audit import __version__
from remmap_container_audit.engine import audit_paths
from remmap_container_audit.report import (
    format_json,
    format_rules_table,
    format_sarif,
    format_text,
    should_fail,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap-container-audit",
        description="Zero-dependency offline security auditor for Dockerfiles, Compose files, and OCI runtime configs.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Files or directories to audit (optional leading 'audit' or 'list-rules' subcommand supported).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--output",
        "-o",
        help="Write report output to a file path instead of stdout.",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info", "none"),
        default="high",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high).",
    )
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        help="Rule ID(s) to ignore (repeatable or comma-separated, e.g. --ignore CTR003,CTR011).",
    )
    parser.add_argument(
        "--rules",
        action="store_true",
        help="List all built-in rules (CTR001-CTR024) and exit.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"remmap-container-audit {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    paths = list(args.paths)
    if args.rules or (paths and paths[0] == "list-rules"):
        print(format_rules_table())
        return 0

    if paths and paths[0] == "audit":
        paths = paths[1:]

    if not paths:
        paths = ["."]

    ignore_rules: set[str] = set()
    for item in args.ignore:
        for tok in item.split(","):
            tok = tok.strip().upper()
            if tok:
                ignore_rules.add(tok)

    result = audit_paths(paths, ignore_rules=ignore_rules)

    if args.format == "json":
        rendered = format_json(result)
    elif args.format == "sarif":
        rendered = format_sarif(result)
    else:
        rendered = format_text(result)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 1 if should_fail(result, args.fail_on) else 0
