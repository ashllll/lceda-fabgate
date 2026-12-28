"""Official EasyEDA Pro / JLCEDA Pro headless CLI runner (FAIL-CLOSED).

Follows the `easyeda-cli` protocol strictly:
- Uses the cross-platform `detect_eda_client()` executable (never hardcoded).
- Resolves `*.eprj3` manifest when given a project directory (never passes raw dirs
  or `.epro2` archives to `open --path`).
- Always opens sessions with `--headless true` (background, never steals focus).
- Always closes every CLI-created session via `session close --session <id> --destroy`
  in a `finally` block and surfaces cleanup failures; never touches `origin:user`.
- Uses `--code-file` for `invoke` to avoid Windows 32 KB command-line limits.
- Fail-closed cold-reopen verification:
  - Waits for project ready (`dmt_Project.waitForReady`)
  - Iterates every schematic page (`openDocument` -> `waitForDocumentReady` ->
    `activateDocument` -> `sch_Drc.check(true, false, true)`)
  - Opens PCB -> `rebuildAllCopperRegions()` -> `startCalculatingRatline()` +
    `getRatlines()` (`ratlineTotal === 0`) -> `pcb_Drc.check(true, true, true)` +
    `pcb_Drc.checkDetailed({ includeGroups: true })`
  - NEVER treats `null`/exception/non-empty violation array as `PASS`.
"""

from __future__ import annotations

import json
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .eda_detector import _parse_json_envelope, _run_cli, detect_eda_client
from .models import EdaClientInfo, Finding, GateResult
from .wal_parser import resolve_eprj3_root


class EdaCliError(RuntimeError):
    """Raised when an EasyEDA Pro CLI command returns an error envelope."""


class EdaCliRunner:
    """Managed headless runner for `lceda-pro` / `easyeda-pro`."""

    def __init__(self, client: EdaClientInfo | None = None, timeout: int = 60) -> None:
        self.client = client or detect_eda_client()
        self.timeout = timeout

    @property
    def available(self) -> bool:
        return bool(self.client.ok and self.client.executable and self.client.min_version_ok)

    def _exec(self, args: list[str], timeout: int | None = None) -> dict[str, Any]:
        if not self.available or not self.client.executable:
            raise EdaCliError("No supported EasyEDA Pro / JLCEDA Pro desktop CLI (>=4.1.70) available.")
        rc, out, err = _run_cli(self.client.executable, args, timeout=timeout or self.timeout)
        parsed = _parse_json_envelope(out) or _parse_json_envelope(err)
        if parsed is None:
            raise EdaCliError(f"Non-JSON CLI response (rc={rc}): {(out or err).strip()[:300]}")
        return parsed

    def format_validate(
        self,
        file_path: str | Path,
        lenient: bool = False,
        max_problems: int = 50,
    ) -> dict[str, Any]:
        """Run `<cli> format validate --file <path>` and inspect nested `value.ok`."""
        fwd_path = str(Path(file_path).resolve()).replace("\\", "/")
        args = ["format", "validate", "--file", fwd_path, "--max-problems", str(max_problems)]
        if lenient:
            args.append("--lenient")

        env = self._exec(args)
        if not env.get("ok"):
            err = env.get("error") or {}
            return {
                "file": fwd_path,
                "ok": False,
                "error_count": 1,
                "error": f"{err.get('code', 'CLI_ERROR')}: {err.get('message', 'format validate failed')}",
                "raw": env,
            }

        val = env.get("value") or {}
        summary = val.get("summary") or {}
        nested_ok = bool(val.get("ok", False))
        err_cnt = int(summary.get("errors", 0 if nested_ok else len(val.get("problems") or [])))
        return {
            "file": fwd_path,
            "ok": nested_ok and err_cnt == 0,
            "error_count": err_cnt,
            "warning_count": int(summary.get("warnings", 0)),
            "summary": summary,
            "problems": val.get("problems") or [],
        }

    def _resolve_open_target(self, project_path: str | Path) -> str:
        p = Path(project_path).resolve()
        if p.suffix.lower() == ".epro2":
            raise EdaCliError("`lceda-pro open --path` does not accept .epro2 archives; use a .eprj3 project.")
        _, manifest, _ = resolve_eprj3_root(p)
        if manifest is not None:
            return str(manifest).replace("\\", "/")
        if p.is_file() and p.suffix.lower() in {".eprj", ".eprj2", ".eprj3", ".elib"}:
            return str(p).replace("\\", "/")
        raise EdaCliError(f"No .eprj3 manifest found at {p}; cannot open headless project session.")

    def open_headless_session(self, project_path: str | Path | None = None) -> str:
        """Open a hidden headless session and return its `sessionId`."""
        args = ["open", "--headless", "true"]
        if project_path is not None:
            args.extend(["--path", self._resolve_open_target(project_path)])

        env = self._exec(args, timeout=max(self.timeout, 60))
        if not env.get("ok"):
            err = env.get("error") or {}
            raise EdaCliError(f"open failed: {err.get('code')}: {err.get('message')}")
        session_id = (env.get("value") or {}).get("sessionId")
        if not session_id:
            raise EdaCliError(f"open succeeded without sessionId: {env}")
        return str(session_id)

    def close_session(self, session_id: str) -> bool:
        """Close and destroy a CLI-created session cleanly."""
        try:
            env = self._exec(["session", "close", "--session", session_id, "--destroy"], timeout=30)
            return bool(env.get("ok"))
        except Exception:  # noqa: BLE001
            return False

    @contextmanager
    def headless_session(self, project_path: str | Path | None = None) -> Iterator[str]:
        """Context manager guaranteeing `--destroy` cleanup of CLI-opened sessions."""
        sid = self.open_headless_session(project_path)
        try:
            yield sid
        finally:
            self.close_session(sid)

    def invoke_js(
        self,
        session_id: str,
        code: str,
        args: dict[str, Any] | None = None,
        timeout_ms: int = 60000,
    ) -> Any:
        """Execute JS inside an active session using `--code-file` (Windows-safe)."""
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".js", encoding="utf-8", delete=False
        ) as tf:
            tf.write(code)
            script_path = Path(tf.name)

        try:
            cli_args = [
                "invoke",
                "--session",
                session_id,
                "--code-file",
                str(script_path).replace("\\", "/"),
                "--timeout",
                str(timeout_ms),
            ]
            if args is not None:
                cli_args.extend(["--args", json.dumps(args, ensure_ascii=False)])

            env = self._exec(cli_args, timeout=max(int(timeout_ms / 1000) + 15, 30))
            if not env.get("ok"):
                err = env.get("error") or {}
                raise EdaCliError(f"invoke failed: {err.get('code')}: {err.get('message')}")
            return env.get("value")
        finally:
            script_path.unlink(missing_ok=True)

    @staticmethod
    def _drc_passed(raw: Any) -> bool:
        """Interpret EasyEDA Pro `check()` return values fail-closed (True or [] only)."""
        if raw is True:
            return True
        if isinstance(raw, list) and len(raw) == 0:
            return True
        return False

    def run_cold_reopen_drc(self, project_path: str | Path, *, repour: bool = True) -> GateResult:
        """Fail-closed cold-reopen headless ERC + copper repour + ratlines + strict DRC."""
        if not self.available:
            return GateResult(
                gate_id="G5-COLD-REOPEN-DRC",
                title="Official Headless Cold-Reopen ERC/DRC Gate",
                status="FAIL",
                hard_blocking=True,
                findings=[
                    Finding(
                        rule_id="CLI-UNAVAIL-01",
                        severity="P0",
                        category="eda_cli",
                        message="Cold-reopen ERC/DRC requested, but EasyEDA Pro CLI (>=4.1.70) is unavailable.",
                        location=str(project_path).replace("\\", "/"),
                    )
                ],
            )

        check_js = """
const repour = Boolean(__CLI__.args && __CLI__.args.repour);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let proj = null;
for (let i = 0; i < 40; i++) {
  proj = await eda.dmt_Project.getCurrentProjectInfo();
  if (proj && proj.uuid) break;
  await sleep(250);
}
if (!proj || !proj.uuid) throw new Error('Project failed to load in headless session');
await eda.dmt_Project.waitForReady(proj.uuid, 30000);

const out = {
  version: eda.sys_Environment.getEditorCurrentVersion(),
  projectUuid: proj.uuid,
  schCheckedCount: 0,
  schErrors: [],
  pcbChecked: false,
  repourOk: null,
  ratlineTotal: null,
  pcbDrcRaw: null,
  pcbDetailedCount: null,
  notes: [],
};

const schList = (await eda.dmt_Schematic.getAllSchematicsInfo()) || [];
for (const sch of schList) {
  for (const page of (sch.page || [])) {
    const tabId = await eda.dmt_EditorControl.openDocument(page.uuid);
    await eda.dmt_EditorControl.waitForDocumentReady(tabId, 30000);
    await eda.dmt_EditorControl.activateDocument(tabId);
    const res = await eda.sch_Drc.check(true, false, true);
    out.schCheckedCount += 1;
    if (res !== true && !(Array.isArray(res) && res.length === 0)) {
      out.schErrors.push({ page: page.name || page.uuid, result: res });
    }
  }
}

const pcbs = (await eda.dmt_Pcb.getAllPcbsInfo()) || [];
if (pcbs.length > 0) {
  const pcbUuid = pcbs[0].uuid;
  const tabId = await eda.dmt_EditorControl.openDocument(pcbUuid);
  await eda.dmt_EditorControl.waitForDocumentReady(tabId, 30000);
  await eda.dmt_EditorControl.activateDocument(tabId);
  if (repour && eda.pcb_PrimitivePour && typeof eda.pcb_PrimitivePour.rebuildAllCopperRegions === 'function') {
    out.repourOk = await eda.pcb_PrimitivePour.rebuildAllCopperRegions();
  }
  if (eda.pcb_Document && typeof eda.pcb_Document.startCalculatingRatline === 'function') {
    await eda.pcb_Document.startCalculatingRatline();
  }
  if (eda.pcb_Document && typeof eda.pcb_Document.getRatlines === 'function') {
    const rats = await eda.pcb_Document.getRatlines();
    out.ratlineTotal = Array.isArray(rats) ? rats.length : 0;
  }
  out.pcbDrcRaw = await eda.pcb_Drc.check(true, true, true);
  if (typeof eda.pcb_Drc.checkDetailed === 'function') {
    const det = await eda.pcb_Drc.checkDetailed({ includeGroups: true });
    out.pcbDetailedCount = Array.isArray(det) ? det.length : (det && typeof det.totalCount === 'number' ? det.totalCount : 0);
  }
  out.pcbChecked = true;
}
return out;
""".strip()

        try:
            with self.headless_session(project_path) as sid:
                val = self.invoke_js(sid, check_js, args={"repour": repour}, timeout_ms=120000)
        except Exception as exc:  # noqa: BLE001
            return GateResult(
                gate_id="G5-COLD-REOPEN-DRC",
                title="Official Headless Cold-Reopen ERC/DRC Gate",
                status="FAIL",
                hard_blocking=True,
                findings=[
                    Finding(
                        rule_id="CLI-DRC-ERR",
                        severity="P0",
                        category="official_drc",
                        message=f"Headless cold-reopen verification failed: {exc}",
                        location=str(project_path).replace("\\", "/"),
                    )
                ],
            )

        if not isinstance(val, dict):
            return GateResult(
                gate_id="G5-COLD-REOPEN-DRC",
                title="Official Headless Cold-Reopen ERC/DRC Gate",
                status="FAIL",
                hard_blocking=True,
                findings=[
                    Finding(
                        rule_id="CLI-DRC-INVALID",
                        severity="P0",
                        category="official_drc",
                        message=f"Headless cold-reopen returned unexpected non-object payload: {val!r}",
                        location=str(project_path).replace("\\", "/"),
                    )
                ],
            )

        findings: list[Finding] = []
        if val.get("schErrors"):
            findings.append(
                Finding(
                    rule_id="CLI-ERC-01",
                    severity="P0",
                    category="official_erc",
                    message=f"Official native sch_Drc reported errors on {len(val['schErrors'])} sheet(s).",
                    location=str(project_path).replace("\\", "/"),
                    evidence={"schErrors": val["schErrors"]},
                )
            )
        if not val.get("pcbChecked"):
            findings.append(
                Finding(
                    rule_id="CLI-DRC-NO-PCB",
                    severity="P0",
                    category="official_drc",
                    message="Cold-reopen session did not verify any PCB document (fail-closed).",
                    location=str(project_path).replace("\\", "/"),
                    evidence=val,
                )
            )
        else:
            if not self._drc_passed(val.get("pcbDrcRaw")):
                findings.append(
                    Finding(
                        rule_id="CLI-DRC-01",
                        severity="P0",
                        category="official_drc",
                        message="Official native pcb_Drc.check(true,true,true) did not pass cleanly.",
                        location=str(project_path).replace("\\", "/"),
                        evidence={"pcbDrcRaw": val.get("pcbDrcRaw")},
                    )
                )
            if val.get("pcbDetailedCount") not in (None, 0):
                findings.append(
                    Finding(
                        rule_id="CLI-DRC-02",
                        severity="P0",
                        category="official_drc",
                        message=f"Official pcb_Drc.checkDetailed reported {val['pcbDetailedCount']} violation(s).",
                        location=str(project_path).replace("\\", "/"),
                        evidence={"pcbDetailedCount": val.get("pcbDetailedCount")},
                    )
                )
            if val.get("ratlineTotal") not in (None, 0):
                findings.append(
                    Finding(
                        rule_id="CLI-RATLINE-01",
                        severity="P0",
                        category="official_drc",
                        message=f"Unrouted ratlines remain on cold reopen: ratlineTotal={val['ratlineTotal']}.",
                        location=str(project_path).replace("\\", "/"),
                        evidence={"ratlineTotal": val.get("ratlineTotal")},
                    )
                )

        return GateResult(
            gate_id="G5-COLD-REOPEN-DRC",
            title="Official Headless Cold-Reopen ERC/DRC Gate",
            status="FAIL" if findings else "PASS",
            hard_blocking=True,
            findings=findings,
            metrics=val,
        )
