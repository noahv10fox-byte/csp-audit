"""Command-line interface for csp-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from . import __version__
from .core import AuditResult, audit_argument, audit_text
from .gate import (
    GateError,
    add_ci_options,
    build_sarif,
    emit_format,
    finalize,
    suppression_line,
)
from .report import render_text, report_to_dict

TOOL = "csp-audit"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="csp-audit",
        description="Audit Content-Security-Policy headers, HTML meta tags or policies.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "path",
        nargs="?",
        help="file with HTTP headers or HTML, or - to read from standard input",
    )
    parser.add_argument(
        "--policy",
        help="raw Content-Security-Policy value to audit instead of a header file",
    )
    parser.add_argument("--json", action="store_true", help="emit the audit as JSON")
    add_ci_options(parser, "exit with status 2 when the audit has findings")
    return parser


def _read_stdin() -> str:
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is None:
        text: str = sys.stdin.read()
        return text
    data: bytes = buffer.read()
    return data.decode("utf-8-sig")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.policy is not None and args.path is not None:
        parser.error("use either PATH or --policy, not both")
    if args.policy is None and args.path is None:
        parser.error("provide a PATH or --policy")
    result: AuditResult
    if args.policy is not None:
        result = audit_argument(args.policy)
    elif args.path == "-":
        try:
            result = audit_text(_read_stdin(), "stdin")
        except UnicodeDecodeError:
            print("error: stdin is not valid UTF-8 text", file=sys.stderr)
            return 1
    else:
        path = Path(args.path)
        if not path.is_file():
            print(f"error: cannot read {args.path}: no such file or directory", file=sys.stderr)
            return 1
        try:
            data = path.read_bytes()
        except OSError as exc:
            print(f"error: cannot read {args.path}: {exc.strerror or exc}", file=sys.stderr)
            return 1
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            print(f"error: cannot read {args.path}: not valid UTF-8 text", file=sys.stderr)
            return 1
        result = audit_text(text, args.path)

    records = [
        {
            "path": result.source,
            "line": 1,
            "code": finding.code,
            "severity": finding.severity,
            "message": finding.message,
        }
        for finding in result.findings
    ]
    try:
        outcome = finalize(records, args, tool=TOOL, version=__version__)
    except GateError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    kept = tuple(
        finding for index, finding in enumerate(result.findings) if index in outcome.kept_ids
    )
    filtered = replace(result, findings=kept)

    fmt = emit_format(args)
    if fmt == "sarif":
        print(
            json.dumps(
                build_sarif(
                    TOOL, __version__, outcome.kept, suppressed_count=len(outcome.suppressed)
                ),
                indent=2,
            )
        )
    elif fmt == "json":
        payload: dict[str, object] = report_to_dict(filtered)
        if outcome.suppressed:
            payload["suppressed_count"] = len(outcome.suppressed)
        print(json.dumps(payload, indent=2))
    else:
        print(render_text(filtered))
        if outcome.suppressed:
            print(suppression_line(outcome))

    if outcome.should_fail():
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
