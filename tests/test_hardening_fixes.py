"""Regression tests for safe_autofix cleanup/atomic writes and cli_runner base_name sanitization."""
from __future__ import annotations

import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from lceda_fabgate import cli_runner, safe_autofix


def test_export_manufacture_artifacts_rejects_traversal_base_name(tmp_path: Path) -> None:
    runner = cli_runner.EdaCliRunner()
    for bad in ("", "   ", ".", "..", "../escape", r"..\escape", "sub/name", r"sub\name", "a\x00b", "C:name"):
        with pytest.raises(ValueError, match="Invalid export base_name"):
            runner.export_manufacture_artifacts(tmp_path / "proj.eprj3", tmp_path / "out", base_name=bad)


def test_apply_safe_autofix_cleans_up_copy_on_contract_violation(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    eprj = proj / "demo.eprj3"
    eprj.write_text('{"project":{}}', encoding="utf-8")
    out_dir = tmp_path / "out"

    with patch.object(
        safe_autofix,
        "verify_functional_contract_preserved",
        side_effect=RuntimeError("synthetic contract failure"),
    ):
        with pytest.raises(RuntimeError, match="synthetic contract failure"):
            safe_autofix.apply_safe_autofix(proj, out_dir)

    assert not (out_dir / "copy" / "proj").exists()


def test_rmtree_force_removes_readonly_file(tmp_path: Path) -> None:
    target = tmp_path / "ro_dir"
    target.mkdir()
    fp = target / "locked.txt"
    fp.write_text("data", encoding="utf-8")
    fp.chmod(stat.S_IREAD)

    safe_autofix._rmtree_force(target)
    assert not target.exists()


def test_atomic_write_bytes_replaces_content_without_leftover_tmp(tmp_path: Path) -> None:
    fp = tmp_path / "doc.epcb2"
    fp.write_bytes(b"old\r\n")
    safe_autofix._atomic_write_bytes(fp, b"new\n")
    assert fp.read_bytes() == b"new\n"
    assert [p.name for p in tmp_path.iterdir()] == ["doc.epcb2"]
