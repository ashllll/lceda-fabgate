"""Cross-platform EasyEDA Pro / JLCEDA Pro CLI detector and runtime bridge probe.

Zero external dependencies; never hardcodes a single install path and always
decodes subprocess streams as UTF-8 (preventing Windows CP936 crashes on CJK paths).
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .models import DoctorResult, EdaClientInfo

MIN_CLI_VERSION = (4, 1, 70)
VERSION_RE = re.compile(r"(?:JLCEDA|EasyEDA)\s+Pro\s+(\d+\.\d+\.\d+)(?:\.[0-9a-fA-F]+)?")
DISTRIBUTIONS = (
    ("lceda-pro", "mainland"),
    ("easyeda-pro", "international"),
)


def parse_version_tuple(version_str: str | None) -> tuple[int, int, int] | None:
    if not version_str:
        return None
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)", version_str.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def is_version_supported(version_str: str | None) -> bool:
    parsed = parse_version_tuple(version_str)
    return parsed is not None and parsed >= MIN_CLI_VERSION


def _candidate_paths() -> list[tuple[str, str, Path, bool]]:
    """Collect candidate (distribution, edition, executable_path, on_path) tuples."""
    found: list[tuple[str, str, Path, bool]] = []
    seen: set[str] = set()
    sys_name = platform.system().lower()

    def _add(dist: str, edition: str, path: Path, on_path: bool) -> None:
        if not path.is_file():
            return
        norm = str(path.resolve()).lower() if sys_name == "windows" else str(path.resolve())
        if norm in seen:
            return
        seen.add(norm)
        found.append((dist, edition, path.resolve(), on_path))

    # 1. Probe PATH first (highest priority)
    for dist, edition in DISTRIBUTIONS:
        which_path = shutil.which(dist)
        if which_path:
            _add(dist, edition, Path(which_path), True)

    # 2. Well-known platform locations (read-only fallback)
    if sys_name == "windows":
        roots = [
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")),
            Path(os.environ.get("LOCALAPPDATA", "")) / "Programs",
        ]
        for root in roots:
            if not str(root):
                continue
            for dist, edition in DISTRIBUTIONS:
                _add(dist, edition, root / dist / f"{dist}.exe", False)
    elif sys_name == "darwin":
        mac_map = [
            ("lceda-pro", "mainland", Path("/Applications/JLCEDA-Pro.app/Contents/MacOS/lceda-pro")),
            ("easyeda-pro", "international", Path("/Applications/EasyEDA-Pro.app/Contents/MacOS/easyeda-pro")),
        ]
        for dist, edition, p in mac_map:
            _add(dist, edition, p, False)
    else:
        for dist, edition in DISTRIBUTIONS:
            for prefix in (Path("/opt") / dist, Path("/usr/local/bin"), Path("/usr/bin")):
                _add(dist, edition, prefix / dist, False)

    return found


def _run_cli(executable: str, args: list[str], timeout: int = 20) -> tuple[int, str, str]:
    """Run an EasyEDA CLI command safely with UTF-8 decoding (no shell window)."""
    creationflags = 0x08000000 if platform.system().lower() == "windows" else 0
    proc = subprocess.run(
        [executable, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=creationflags,
    )
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _parse_json_envelope(text: str) -> dict[str, Any] | None:
    stripped = text.strip()
    if not stripped:
        return None
    for line in reversed(stripped.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        return None


def detect_eda_client(timeout: int = 20) -> EdaClientInfo:
    """Detect installed EasyEDA Pro / JLCEDA Pro desktop CLI without side effects."""
    candidates = _candidate_paths()
    if not candidates:
        return EdaClientInfo(
            ok=False,
            warnings=[
                "No EasyEDA Pro / JLCEDA Pro desktop CLI (>=4.1.70) detected on PATH or standard install paths."
            ],
        )

    probed_list: list[dict[str, Any]] = []
    warnings: list[str] = []

    for dist, edition, exe_path, on_path in candidates:
        version: str | None = None
        cli_capable = False
        try:
            rc, out, err = _run_cli(str(exe_path), ["--help"], timeout=timeout)
            combined = f"{out}\n{err}"
            m = VERSION_RE.search(combined)
            if m:
                version = m.group(1)
            cli_capable = rc == 0 and ("Usage:" in combined or "doctor" in combined)
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"Failed probing {exe_path}: {exc}")

        probed_list.append(
            {
                "distribution": dist,
                "edition": edition,
                "executable": str(exe_path).replace("\\", "/"),
                "install_dir": str(exe_path.parent).replace("\\", "/"),
                "version": version,
                "on_path": on_path,
                "cli_capable": cli_capable,
                "min_version_ok": is_version_supported(version),
            }
        )

    # Prefer CLI-capable + on-PATH + highest version
    def _rank(item: dict[str, Any]) -> tuple[int, int, tuple[int, int, int]]:
        ver = parse_version_tuple(item["version"]) or (0, 0, 0)
        return (int(item["cli_capable"]), int(item["on_path"]), ver)

    probed_list.sort(key=_rank, reverse=True)
    selected = probed_list[0]

    editions = {item["edition"] for item in probed_list if item["cli_capable"]}
    if len(editions) > 1:
        warnings.append("Both mainland (lceda-pro) and international (easyeda-pro) editions detected.")
    if not selected["min_version_ok"]:
        warnings.append(
            f"Detected version {selected['version']!r} is below minimum supported CLI version 4.1.70."
        )

    return EdaClientInfo(
        ok=bool(selected["cli_capable"]),
        distribution=selected["distribution"],
        edition=selected["edition"],
        executable=selected["executable"],
        install_dir=selected["install_dir"],
        version=selected["version"],
        on_path=selected["on_path"],
        cli_capable=selected["cli_capable"],
        min_version_ok=selected["min_version_ok"],
        warnings=warnings,
        candidates=probed_list,
    )


def probe_doctor(client: EdaClientInfo | None = None, timeout: int = 20) -> DoctorResult:
    """Run `<cli> doctor` and `<cli> mode query` against the detected desktop client."""
    info = client or detect_eda_client(timeout=timeout)
    if not info.ok or not info.executable:
        return DoctorResult(
            ok=False,
            error="No usable EasyEDA Pro / JLCEDA Pro CLI found.",
        )

    try:
        _, doc_out, doc_err = _run_cli(info.executable, ["doctor"], timeout=timeout)
        doc_json = _parse_json_envelope(doc_out) or _parse_json_envelope(doc_err)
    except Exception as exc:  # noqa: BLE001
        return DoctorResult(ok=False, error=f"doctor failed: {exc}")

    mode_json: dict[str, Any] | None = None
    try:
        _, mode_out, mode_err = _run_cli(info.executable, ["mode", "query"], timeout=timeout)
        mode_json = _parse_json_envelope(mode_out) or _parse_json_envelope(mode_err)
    except Exception:  # noqa: BLE001
        mode_json = None

    if not doc_json or not doc_json.get("ok"):
        return DoctorResult(
            ok=False,
            error=(doc_json or {}).get("error", {}).get("message", "Invalid doctor JSON response"),
            raw_doctor=doc_json,
            raw_mode=mode_json,
        )

    val = doc_json.get("value") or {}
    mode_val = (mode_json or {}).get("value") or {}
    return DoctorResult(
        ok=True,
        connected=bool(val.get("connected")),
        endpoint=val.get("endpoint"),
        bridge_version=val.get("bridgeVersion"),
        version_match=val.get("versionMatch"),
        run_mode=mode_val.get("mode"),
        raw_doctor=doc_json,
        raw_mode=mode_json,
    )
