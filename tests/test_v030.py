"""Tests for 0.3.0 features."""

from __future__ import annotations

from csp_audit.core import audit_argument


def test_v030_wasm_and_filesystem_sources() -> None:
    result = audit_argument(
        "default-src 'self'; script-src 'wasm-unsafe-eval'; img-src filesystem: https:"
    )
    codes = {f.code for f in result.findings}
    assert "wasm-unsafe-eval" in codes
    assert "filesystem-source" in codes
