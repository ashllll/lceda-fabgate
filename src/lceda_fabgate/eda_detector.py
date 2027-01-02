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
        if not path.is_absolute() or not path.is_file():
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
            _add(dist, edition, Path(which_path).resolve(), True)

    # 2. Well-known platform locations + Windows Uninstall registry (read-only fallback)
    if sys_name == "windows":
        roots: list[Path] = []
        for env_key, default_val in (
            ("ProgramFiles", r"C:\Program Files"),
            ("ProgramW6432", r"C:\Program Files"),
            ("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        ):
            raw_root = (os.environ.get(env_key) or default_val).strip()
            if raw_root:
                p = Path(raw_root)
                if p.is_absolute():
                    roots.append(p)
        local_app = (os.environ.get("LOCALAPPDATA") or "").strip()
        if local_app:
            la_path = Path(local_app)
            if la_path.is_absolute():
                roots.append(la_path / "Programs")

        folder_names = {
            "lceda-pro": ("lceda-pro", "JLCEDA Pro", "JLCEDA-Pro"),
            "easyeda-pro": ("easyeda-pro", "EasyEDA Pro", "EasyEDA-Pro"),
        }
        for root in roots:
            for dist, edition in DISTRIBUTIONS:
                for fname in folder_names[dist]:
                    _add(dist, edition, root / fname / f"{dist}.exe", False)
        try:
            import winreg  # type: ignore[import-not-found]

            reg_paths = (
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            )
            for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                for rpath in reg_paths:
                    try:
                        with winreg.OpenKey(hive, rpath) as key:
                            for idx in range(winreg.QueryInfoKey(key)[0]):
                                try:
                                    sub_name = winreg.EnumKey(key, idx)
                                    with winreg.OpenKey(key, sub_name) as sub:
                                        loc, _ = winreg.QueryValueEx(sub, "InstallLocation")
                                        if loc:
                                            loc_p = Path(str(loc).strip('"').strip())
                                            if loc_p.is_absolute():
                                                for dist, edition in DISTRIBUTIONS:
                                                    _add(dist, edition, loc_p / f"{dist}.exe", False)
                                except OSError:
                                    continue
                    except OSError:
                        continue
        except ImportError:
            pass
    elif sys_name == "darwin":
        app_roots = [Path("/Applications")]
        try:
            home_apps = Path.home() / "Applications"
            if home_apps.is_absolute():
                app_roots.append(home_apps)
        except Exception:  # noqa: BLE001
            pass
        mac_rel_map = (
            ("lceda-pro", "mainland", "嘉立创EDA(专业版).app/Contents/MacOS/LCEDA-Pro"),
            ("lceda-pro", "mainland", "嘉立创EDA专业版.app/Contents/MacOS/LCEDA-Pro"),
            ("lceda-pro", "mainland", "LCEDA-Pro.app/Contents/MacOS/LCEDA-Pro"),
            ("lceda-pro", "mainland", "JLCEDA-Pro.app/Contents/MacOS/lceda-pro"),
            ("lceda-pro", "mainland", "JLCEDA Pro.app/Contents/MacOS/lceda-pro"),
            ("lceda-pro", "mainland", "JLCEDA Pro.app/Contents/MacOS/LCEDA-Pro"),
            ("easyeda-pro", "international", "EasyEDA-Pro.app/Contents/MacOS/easyeda-pro"),
            ("easyeda-pro", "international", "EasyEDA Pro.app/Contents/MacOS/EasyEDA-Pro"),
            ("easyeda-pro", "international", "EasyEDA Pro.app/Contents/MacOS/easyeda-pro"),
        )
        for aroot in app_roots:
            for dist, edition, rel_bin in mac_rel_map:
                _add(dist, edition, aroot / rel_bin, False)
    else:
        extra_linux_dirs: list[Path] = []
        try:
            local_bin = Path.home() / ".local" / "bin"
            if local_bin.is_absolute():
                extra_linux_dirs.append(local_bin)
        except Exception:  # noqa: BLE001
            pass
        linux_folders = {
            "lceda-pro": ("/opt/lceda-pro", "/opt/JLCEDA Pro", "/opt/JLCEDA-Pro"),
            "easyeda-pro": ("/opt/easyeda-pro", "/opt/EasyEDA Pro", "/opt/EasyEDA-Pro"),
        }
        for dist, edition in DISTRIBUTIONS:
            for ldir in linux_folders[dist]:
                _add(dist, edition, Path(ldir) / dist, False)
            for prefix in (Path("/usr/local/bin"), Path("/usr/bin"), *extra_linux_dirs):
                _add(dist, edition, prefix / dist, False)

    return found


def _run_cli(executable: str, args: list[str], timeout: int = 20) -> tuple[int, str, str]:
    """Run an EasyEDA CLI command safely with UTF-8 decoding (no shell window)."""
    creationflags = 0x08000000 if platform.system().lower() == "windows" else 0
    exe_parent = Path(executable).parent
    cwd = str(exe_parent) if exe_parent.is_dir() else None
    proc = subprocess.run(
        [executable, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        cwd=cwd,
        creationflags=creationflags,
    )
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _parse_json_envelope(text: str, *, require_ok: bool = False) -> dict[str, Any] | None:
    stripped = text.strip()
    if not stripped:
        return None

    def _accept(obj: Any) -> bool:
        if not isinstance(obj, dict):
            return False
        if require_ok:
            return "ok" in obj and isinstance(obj.get("ok"), bool)
        return True

    # 1. Try full-text JSON first
    try:
        parsed = json.loads(stripped)
        if _accept(parsed):
            return parsed
    except json.JSONDecodeError:
        pass

    # 2. Scan ONLY top-level `{` at brace-depth 0 (respecting string quotes/escapes)
    # so a truncated unclosed outer `{"ok":false,"meta":{"ok":true}}` NEVER yields its inner dict!
    decoder = json.JSONDecoder()
    candidates: list[dict[str, Any]] = []
    n = len(stripped)
    i = 0
    depth = 0
    in_str = False
    esc = False
    while i < n:
        ch = stripped[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "{":
            if depth == 0:
                try:
                    obj, end_off = decoder.raw_decode(stripped[i:])
                    if isinstance(obj, dict):
                        candidates.append(obj)
                        i += max(end_off, 1)
                        continue
                except json.JSONDecodeError:
                    pass
            depth += 1
            i += 1
            continue
        if ch == "}":
            if depth > 0:
                depth -= 1
            i += 1
            continue
        i += 1

    if require_ok:
        ok_matches = [c for c in candidates if _accept(c)]
        return ok_matches[-1] if ok_matches else None
    if candidates:
        envelope_matches = [c for c in candidates if "ok" in c and isinstance(c.get("ok"), bool)]
        return envelope_matches[-1] if envelope_matches else candidates[-1]
    return None


def _fallback_read_installed_version(exe_path: Path) -> str | None:
    """Read client semantic version (`4.1.x`) from `resources/app/version.txt`, `package.json`, or `version`."""
    install_dir = exe_path.parent
    version_files = (
        install_dir / "resources" / "app" / "version.txt",
        install_dir.parent / "Resources" / "app" / "version.txt",
        install_dir / "version",
    )
    for vf in version_files:
        if vf.is_file():
            try:
                raw_v = vf.read_text(encoding="utf-8", errors="replace").strip()
                m = re.search(r"\b(\d+\.\d+\.\d+)\b", raw_v)
                if m and parse_version_tuple(m.group(1)):
                    return m.group(1)
            except OSError:
                continue
    for pkg in (
        install_dir / "resources" / "app" / "package.json",
        install_dir.parent / "Resources" / "app" / "package.json",
    ):
        if pkg.is_file():
            try:
                pobj = json.loads(pkg.read_text(encoding="utf-8", errors="replace"))
                if isinstance(pobj, dict) and parse_version_tuple(str(pobj.get("version") or "")):
                    return str(pobj["version"]).strip()
            except Exception:  # noqa: BLE001
                continue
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
            else:
                version = _fallback_read_installed_version(exe_path)
            cli_capable = rc == 0 and ("Usage:" in combined or "doctor" in combined)
            if rc != 0:
                diag = (err or out).strip().replace("\r", " ").replace("\n", " ")[:200]
                warnings.append(f"CLI probe '{exe_path} --help' exited with rc={rc}: {diag or 'no output'}")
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

    # Prefer CLI-capable AND supported version (>=4.1.70), then on-PATH, then highest version
    def _rank(item: dict[str, Any]) -> tuple[int, int, int, tuple[int, int, int]]:
        ver = parse_version_tuple(item["version"]) or (0, 0, 0)
        return (
            int(bool(item["cli_capable"]) and bool(item["min_version_ok"])),
            int(bool(item["cli_capable"])),
            int(bool(item["on_path"])),
            ver,
        )

    probed_list.sort(key=_rank, reverse=True)
    selected = probed_list[0]

    editions = {item["edition"] for item in probed_list if item["cli_capable"] and item["min_version_ok"]}
    if len(editions) > 1:
        warnings.append("Both mainland (lceda-pro) and international (easyeda-pro) editions detected.")
    if not selected["min_version_ok"]:
        warnings.append(
            f"Detected version {selected['version']!r} is below minimum supported CLI version 4.1.70."
        )

    return EdaClientInfo(
        ok=bool(selected["cli_capable"] and selected["min_version_ok"]),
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
        doc_json = _parse_json_envelope(doc_out, require_ok=True) or _parse_json_envelope(doc_err, require_ok=True)
    except Exception as exc:  # noqa: BLE001
        return DoctorResult(ok=False, error=f"doctor failed: {exc}")

    mode_json: dict[str, Any] | None = None
    try:
        _, mode_out, mode_err = _run_cli(info.executable, ["mode", "query"], timeout=timeout)
        mode_json = _parse_json_envelope(mode_out, require_ok=True) or _parse_json_envelope(mode_err, require_ok=True)
    except Exception:  # noqa: BLE001
        mode_json = None

    if not doc_json or not doc_json.get("ok"):
        raw_err = (doc_json or {}).get("error")
        if isinstance(raw_err, dict):
            err_msg = str(raw_err.get("message") or "Invalid doctor JSON response")
        elif raw_err:
            err_msg = str(raw_err)
        else:
            err_msg = "Invalid doctor JSON response"
        return DoctorResult(
            ok=False,
            error=err_msg,
            raw_doctor=doc_json,
            raw_mode=mode_json,
        )

    val = doc_json.get("value")
    if not isinstance(val, dict):
        return DoctorResult(
            ok=False,
            error="Invalid doctor response payload (value is not a JSON object)",
            raw_doctor=doc_json,
            raw_mode=mode_json,
        )
    mode_val = mode_json.get("value") if isinstance(mode_json, dict) and isinstance(mode_json.get("value"), dict) else {}
    connected = bool(val.get("connected"))
    version_match = val.get("versionMatch")
    bridge_ok = connected and (version_match is not False)
    err_msg: str | None = None
    if not connected:
        err_msg = "EasyEDA Pro bridge is not connected (desktop client not running)."
    elif version_match is False:
        err_msg = f"CLI version ({info.version}) does not match running bridge ({val.get('bridgeVersion')})."

    return DoctorResult(
        ok=bridge_ok,
        connected=connected,
        endpoint=val.get("endpoint"),
        bridge_version=val.get("bridgeVersion"),
        version_match=version_match,
        run_mode=mode_val.get("mode"),
        error=err_msg,
        raw_doctor=doc_json,
        raw_mode=mode_json,
    )
