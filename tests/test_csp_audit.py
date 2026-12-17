"""Tests for csp-audit."""

from __future__ import annotations

import io
import json
import sys
import types
from pathlib import Path

import pytest

from csp_audit import __version__
from csp_audit.cli import main
from csp_audit.core import audit_argument, audit_text, extract_policies

WEAK_HEADERS = (
    "HTTP/1.1 200 OK\r\n"
    "Content-Type: text/html\r\n"
    "Content-Security-Policy: default-src *; script-src 'self' 'unsafe-inline' "
    "'unsafe-eval' data: http://cdn.example.com; style-src 'unsafe-inline'\r\n"
)

CLEAN_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)


def test_weak_headers_findings_and_text() -> None:
    result = audit_text(WEAK_HEADERS, "demo.headers")
    assert len(result.policies) == 1
    policy = result.policies[0]
    assert policy.label == "header[1]"
    assert policy.report_only is False
    assert policy.directives["script-src"] == (
        "'self'",
        "'unsafe-inline'",
        "'unsafe-eval'",
        "data:",
        "http://cdn.example.com",
    )
    pairs = {(finding.code, finding.severity) for finding in result.findings}
    expected = {
        ("wildcard-source", "high"),
        ("unsafe-inline", "high"),
        ("unsafe-eval", "high"),
        ("data-source", "high"),
        ("missing-frame-ancestors", "medium"),
        ("missing-base-uri", "medium"),
        ("object-src-weak", "medium"),
        ("insecure-source", "medium"),
        ("unsafe-inline", "medium"),
        ("missing-form-action", "low"),
    }
    assert pairs == expected
    assert len(result.findings) == 10
    assert all(finding.policy == "header[1]" for finding in result.findings)
    messages = [finding.message for finding in result.findings]
    assert "wildcard source '*' is allowed in default-src" in messages
    assert "'unsafe-inline' is allowed in style-src" in messages
    assert "insecure source http://cdn.example.com is allowed in script-src" in messages


def test_clean_policy_no_findings() -> None:
    result = audit_argument(CLEAN_POLICY)
    assert result.findings == ()
    assert result.policies[0].label == "argument"


def test_report_only_and_missing_csp() -> None:
    report_only = (
        "HTTP/1.1 200 OK\n"
        "Content-Security-Policy-Report-Only: default-src 'self'; script-src 'self'; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'\n"
    )
    result = audit_text(report_only, "headers.txt")
    assert len(result.policies) == 1
    assert result.policies[0].report_only is True
    assert [(finding.code, finding.severity) for finding in result.findings] == [
        ("no-enforced-policy", "high"),
        ("report-only", "low"),
    ]
    missing = audit_text("HTTP/1.1 200 OK\nContent-Type: text/html\n", "headers.txt")
    assert missing.policies == ()
    assert len(missing.findings) == 1
    assert missing.findings[0].code == "missing-csp"
    assert missing.findings[0].severity == "high"


def test_empty_policy_and_empty_header() -> None:
    empty = audit_argument("")
    assert [(finding.code, finding.severity) for finding in empty.findings] == [
        ("empty-policy", "high")
    ]
    only_separators = audit_argument(" ; ; ")
    assert [finding.code for finding in only_separators.findings] == ["empty-policy"]
    header = audit_text("Content-Security-Policy:\n", "empty.headers")
    assert len(header.policies) == 1
    assert [finding.code for finding in header.findings] == ["empty-policy"]


def test_multiple_headers_unfolding_and_comma() -> None:
    clean_report = (
        "content-security-policy: default-src 'none'; script-src 'self'; object-src 'none'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'\n"
        "Content-Security-Policy-Report-Only: default-src 'none';\n"
        "  script-src 'self'; object-src 'none'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'\n"
    )
    result = audit_text(clean_report, "multi.headers")
    assert [policy.report_only for policy in result.policies] == [False, True]
    assert [(finding.code, finding.severity) for finding in result.findings] == [
        ("report-only", "low")
    ]
    comma = audit_text(
        "Content-Security-Policy: default-src 'none', script-src 'self'\n", "comma.headers"
    )
    assert len(comma.policies) == 2
    assert [policy.label for policy in comma.policies] == ["header[1]", "header[2]"]
    # A comma separates two policies, so each policy is audited on its own.
    assert any(
        finding.code == "missing-frame-ancestors" and finding.policy == "header[1]"
        for finding in comma.findings
    )
    assert any(
        finding.code == "missing-default-src" and finding.policy == "header[2]"
        for finding in comma.findings
    )


def test_extract_policies_case_and_continuation() -> None:
    text = (
        "X-Test: one\r\n"
        "CONTENT-SECURITY-POLICY: default-src 'none';\r\n"
        "\tscript-src 'self'\r\n"
        "not a header\r\n"
    )
    extracted = extract_policies(text)
    assert extracted == [(False, "default-src 'none'; script-src 'self'")]
    assert extract_policies("") == []


def test_duplicate_invalid_and_missing_directives() -> None:
    result = audit_argument("default-src 'self'; default-src *; bad_name! 'self'")
    codes = [finding.code for finding in result.findings]
    assert "duplicate-directive" in codes
    assert "invalid-directive" in codes
    assert "wildcard-source" not in codes
    assert result.policies[0].directives["default-src"] == ("'self'",)
    bare = audit_argument("base-uri 'self'")
    bare_codes = {finding.code: finding.severity for finding in bare.findings}
    assert bare_codes["missing-default-src"] == "medium"
    assert bare_codes["missing-script-src"] == "high"
    assert bare_codes["object-src-weak"] == "medium"
    assert bare_codes["missing-frame-ancestors"] == "medium"
    assert bare_codes["missing-form-action"] == "low"


def test_source_edge_cases() -> None:
    policy = (
        "default-src 'none' 'self'; "
        "script-src 'self' blob: 'unsafe-hashes' 'unsafe-inline' 'unsafe-inline'; "
        "frame-src data: *; frame-ancestors 'self'; base-uri 'self'; form-action 'self'"
    )
    result = audit_argument(policy)
    pairs = {(finding.code, finding.severity, finding.message) for finding in result.findings}
    assert (
        "none-with-sources",
        "medium",
        "default-src combines 'none' with other sources",
    ) in pairs
    assert ("duplicate-source", "low", "script-src repeats source 'unsafe-inline'") in pairs
    assert ("blob-source", "medium", "blob: source is allowed in script-src") in pairs
    assert ("unsafe-hashes", "medium", "'unsafe-hashes' is allowed in script-src") in pairs
    assert ("data-source", "medium", "data: source is allowed in frame-src") in pairs
    assert ("wildcard-source", "medium", "wildcard source '*' is allowed in frame-src") in pairs
    assert ("unsafe-inline", "high", "'unsafe-inline' is allowed in script-src") in pairs
    low_eval = audit_argument(
        "default-src 'none'; script-src 'self'; style-src 'unsafe-eval'; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    assert [(finding.code, finding.severity) for finding in low_eval.findings] == [
        ("unsafe-eval", "low")
    ]


def test_cli_file_json_strict_and_version(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "demo.headers"
    target.write_text(WEAK_HEADERS)
    assert main([str(target)]) == 0
    out = capsys.readouterr().out
    assert "source: " in out
    assert "policies: 1" in out
    assert "findings: 10" in out
    assert "[high] header[1] wildcard-source:" in out
    assert main([str(target), "--strict"]) == 2
    capsys.readouterr()
    assert main([str(target), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["summary"] == {
        "policies": 1,
        "findings": 10,
        "high": 4,
        "medium": 5,
        "low": 1,
    }
    assert data["policies"][0]["directives"]["style-src"] == ["'unsafe-inline'"]
    assert data["findings"][0]["severity"] == "high"
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert str(exc.value.code) == "0"
    assert capsys.readouterr().out.strip() == f"csp-audit {__version__}"


def test_cli_policy_argument_and_strict(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--policy", CLEAN_POLICY]) == 0
    out = capsys.readouterr().out
    assert "source: argument" in out
    assert "findings: 0" in out
    assert main(["--policy", CLEAN_POLICY, "--strict"]) == 0
    capsys.readouterr()
    assert main(["--policy", "default-src *", "--strict"]) == 2
    out = capsys.readouterr().out
    assert "wildcard-source" in out
    assert "missing-script-src" not in out


def test_cli_stdin_and_missing_header(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("Content-Security-Policy: default-src *\n"))
    assert main(["-"]) == 0
    out = capsys.readouterr().out
    assert "source: stdin" in out
    assert "wildcard-source" in out
    monkeypatch.setattr("sys.stdin", io.StringIO("Content-Type: text/html\n"))
    assert main(["-", "--strict"]) == 2
    out = capsys.readouterr().out
    assert "missing-csp" in out


def test_cli_usage_and_file_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2
    assert "provide a PATH or --policy" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        main([str(tmp_path / "x"), "--policy", CLEAN_POLICY])
    assert exc.value.code == 2
    assert "use either PATH or --policy" in capsys.readouterr().err
    assert main([str(tmp_path / "missing.headers")]) == 1
    assert "error: cannot read" in capsys.readouterr().err
    assert main([str(tmp_path)]) == 1
    assert "error: cannot read" in capsys.readouterr().err


def test_meta_tag_policies_and_attribute_order() -> None:
    page = (
        "<!doctype html><html><head>"
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'self'; script-src 'self'; object-src 'none'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'\">"
        "<META content=\"default-src 'none'; script-src *\" "
        "HTTP-EQUIV=Content-Security-Policy>"
        "</head><body>https://example.com</body></html>"
    )
    extracted = extract_policies(page)
    assert len(extracted) == 2
    assert extracted[0][0] is False
    assert extracted[0][1].startswith("default-src 'self'")
    result = audit_text(page, "page.html")
    assert len(result.policies) == 2
    assert [(f.code, f.severity) for f in result.findings] == [
        ("wildcard-source", "high"),
        ("missing-base-uri", "medium"),
        ("missing-frame-ancestors", "medium"),
        ("missing-form-action", "low"),
    ]
    # The HTML body text is not mistaken for CSP header lines.
    assert (
        audit_text(page.replace("Content-Security-Policy", "X"), "plain.html").findings[0].code
        == "missing-csp"
    )


def test_strict_dynamic_and_nonce_downgrade_unsafe_inline() -> None:
    strict = audit_argument(
        "default-src 'none'; script-src 'strict-dynamic' 'unsafe-inline' https:; "
        "style-src 'self'; object-src 'none'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'"
    )
    pairs = [(f.code, f.severity, f.message) for f in strict.findings]
    assert any(
        code == "unsafe-inline"
        and severity == "low"
        and "ignored by browsers that support 'strict-dynamic'" in message
        for code, severity, message in pairs
    )
    assert (
        "scheme-source",
        "medium",
        "scheme-only source https: allows any HTTPS host in script-src",
    ) in pairs
    nonce = "A" * 20
    nonced = audit_argument(
        f"default-src 'none'; script-src 'nonce-{nonce}' 'unsafe-inline'; "
        "style-src 'self'; object-src 'none'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'"
    )
    assert [(f.code, f.severity) for f in nonced.findings] == [("unsafe-inline", "low")]
    assert "ignored when a nonce or hash is present" in nonced.findings[0].message


def test_default_src_fallback_for_script_and_style() -> None:
    result = audit_argument(
        "default-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'"
    )
    assert [(f.code, f.severity) for f in result.findings] == [("unsafe-inline", "high")]
    styled = audit_argument(
        "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    assert [(f.code, f.severity) for f in styled.findings] == [("unsafe-inline", "medium")]


def test_unknown_directive_and_wildcard_hosts() -> None:
    result = audit_argument(
        "default-src 'none'; script-src https://*; script-srce 'self'; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    pairs = [(f.code, f.severity, f.message) for f in result.findings]
    assert any(
        code == "unknown-directive" and "browsers ignore it" in message
        for code, _, message in pairs
    )
    assert (
        "wildcard-source",
        "high",
        "wildcard host source https://* is allowed in script-src",
    ) in pairs


def test_weak_nonces_and_hashes() -> None:
    valid_hash = "A" * 43
    result = audit_argument(
        "default-src 'none'; script-src 'nonce-abc' 'sha256-short' "
        f"'sha256-{valid_hash}' 'nonce-'; "
        "style-src 'self'; object-src 'none'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'"
    )
    weak = [(f.code, f.severity) for f in result.findings]
    assert weak.count(("weak-nonce", "medium")) == 2
    assert weak.count(("weak-hash", "medium")) == 1
    assert len(weak) == 3


def test_invalid_utf8_and_binary_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = tmp_path / "page.bin"
    binary.write_bytes(b"\xff\xfe\x00Content-Security-Policy: default-src *")
    assert main([str(binary)]) == 1
    assert "not valid UTF-8" in capsys.readouterr().err

    monkeypatch.setattr(sys, "stdin", io.StringIO("Content-Security-Policy: default-src *\n"))
    assert main(["-"]) == 0
    assert "wildcard-source" in capsys.readouterr().out

    monkeypatch.setattr(sys, "stdin", types.SimpleNamespace(buffer=io.BytesIO(b"\xff\xfe")))
    assert main(["-"]) == 1
    assert "stdin is not valid UTF-8" in capsys.readouterr().err


def test_fuzz_random_policies_never_crash() -> None:
    import random

    rng = random.Random(4242)
    alphabet = "abc ';*:/_-{},()=<>\\\n\t0123456789"
    for _ in range(300):
        raw = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 200)))
        result = audit_argument(raw)
        assert len(result.policies) == 1
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 120)))
        audit_text(text, "fuzz")
