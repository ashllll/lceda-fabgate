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
  - Asserts `dmt_Project.waitForReady` and `dmt_EditorControl.waitForDocumentReady`
  - Iterates EVERY schematic page (`sch_Drc.check(true, false, true)`)
  - Iterates EVERY PCB document (`rebuildAllCopperRegions()`, `getRatlines()` pagination
    object `{ items, hasMore, total }`, `pcb_Drc.check(true, false, true)` non-UI mode,
    and `pcb_Drc.checkDetailed({ includeGroups: true })` verifying `state === "passed"`,
    `totalCount === 0`, and `failedItems === 0`).
"""

from __future__ import annotations

import base64
import json
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .eda_detector import _parse_json_envelope, _run_cli, detect_eda_client
from .models import EdaClientInfo, Finding, GateResult
from .wal_parser import resolve_eprj3_root


class EdaCliError(RuntimeError):
    """Raised when an EasyEDA Pro CLI command returns an error envelope or times out."""


class EdaCliRunner:
    """Managed headless runner for `lceda-pro` / `easyeda-pro`."""

    def __init__(self, client: EdaClientInfo | None = None, timeout: int = 60) -> None:
        self.client = client or detect_eda_client()
        self.timeout = timeout
        self.cleanup_warnings: list[str] = []

    @property
    def available(self) -> bool:
        return bool(self.client.ok and self.client.executable and self.client.min_version_ok)

    def _exec(self, args: list[str], timeout: int | None = None) -> dict[str, Any]:
        if not self.available or not self.client.executable:
            raise EdaCliError("No supported EasyEDA Pro / JLCEDA Pro desktop CLI (>=4.1.70) available.")
        eff_timeout = timeout or self.timeout
        try:
            rc, out, err = _run_cli(self.client.executable, args, timeout=eff_timeout)
        except subprocess.TimeoutExpired as exc:
            raise EdaCliError(
                f"EasyEDA CLI command timed out after {eff_timeout}s: {' '.join(args[:4])}"
            ) from exc
        except OSError as exc:
            raise EdaCliError(f"Failed executing EasyEDA CLI: {exc}") from exc

        parsed = _parse_json_envelope(out, require_ok=True) or _parse_json_envelope(err, require_ok=True)
        if parsed is None:
            raise EdaCliError(f"Non-JSON CLI response (rc={rc}): {(out or err).strip()[:300]}")
        if rc != 0 and parsed.get("ok") is True:
            nested_val = parsed.get("value")
            if not (isinstance(nested_val, dict) and nested_val.get("ok") is False):
                raise EdaCliError(f"CLI exited with non-zero rc={rc} despite ok=true envelope: {str(parsed)[:240]}")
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

        try:
            env = self._exec(args)
        except EdaCliError as exc:
            return {
                "file": fwd_path,
                "ok": False,
                "error_count": 1,
                "error": str(exc),
            }

        if not env.get("ok"):
            err = env.get("error") if isinstance(env.get("error"), dict) else {}
            return {
                "file": fwd_path,
                "ok": False,
                "error_count": 1,
                "error": f"{err.get('code', 'CLI_ERROR')}: {err.get('message', 'format validate failed')}",
                "raw": env,
            }

        raw_val = env.get("value")
        if not isinstance(raw_val, dict):
            return {
                "file": fwd_path,
                "ok": False,
                "error_count": 1,
                "error": f"Unexpected non-object format validate value: {raw_val!r}",
                "raw": env,
            }

        summary = raw_val.get("summary") if isinstance(raw_val.get("summary"), dict) else {}
        problems = raw_val.get("problems") if isinstance(raw_val.get("problems"), list) else []
        nested_ok = bool(raw_val.get("ok", False))
        err_cnt = int(
            summary.get(
                "error",
                summary.get("errors", 0 if nested_ok else max(len(problems), 1)),
            )
        )
        warn_cnt = int(summary.get("warning", summary.get("warnings", 0)))
        return {
            "file": fwd_path,
            "ok": nested_ok and err_cnt == 0,
            "error_count": err_cnt,
            "warning_count": warn_cnt,
            "summary": summary,
            "problems": problems,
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
            err = env.get("error") if isinstance(env.get("error"), dict) else {}
            raise EdaCliError(f"open failed: {err.get('code')}: {err.get('message')}")
        val = env.get("value") if isinstance(env.get("value"), dict) else {}
        session_id = val.get("sessionId")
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
            if not self.close_session(sid):
                self.cleanup_warnings.append(
                    f"Failed to cleanly close/destroy headless session '{sid}'."
                )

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
                err = env.get("error") if isinstance(env.get("error"), dict) else {}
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
        """Fail-closed cold-reopen headless ERC + copper repour + ratlines + strict DRC across ALL sheets & PCBs."""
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
const projReady = await eda.dmt_Project.waitForReady(proj.uuid, 30000);
if (!projReady) throw new Error('dmt_Project.waitForReady timed out or returned false');

const out = {
  version: eda.sys_Environment.getEditorCurrentVersion(),
  projectUuid: proj.uuid,
  schExpectedCount: 0,
  schCheckedCount: 0,
  schErrors: [],
  pcbChecked: false,
  pcbCheckedCount: 0,
  pcbReports: [],
  repourOk: true,
  ratlineTotal: 0,
  pcbDrcRaw: true,
  pcbDetailedCount: 0,
  pcbDetailedState: 'passed',
  pcbFailedItems: 0,
  notes: [],
};

const schList = (await eda.dmt_Schematic.getAllSchematicsInfo()) || [];
for (const sch of schList) {
  for (const page of (sch.page || [])) {
    out.schExpectedCount += 1;
    const tabId = await eda.dmt_EditorControl.openDocument(page.uuid);
    if (!tabId) throw new Error('Failed to open schematic page: ' + (page.name || page.uuid));
    const ready = await eda.dmt_EditorControl.waitForDocumentReady(tabId, 30000);
    if (!ready) throw new Error('Schematic page not ready: ' + (page.name || page.uuid));
    await eda.dmt_EditorControl.activateDocument(tabId);
    const res = await eda.sch_Drc.check(true, false, true);
    out.schCheckedCount += 1;
    if (res !== true && !(Array.isArray(res) && res.length === 0)) {
      out.schErrors.push({ page: page.name || page.uuid, result: res });
    }
  }
}

const pcbs = (await eda.dmt_Pcb.getAllPcbsInfo()) || [];
for (const pcb of pcbs) {
  const tabId = await eda.dmt_EditorControl.openDocument(pcb.uuid);
  if (!tabId) throw new Error('Failed to open PCB document: ' + (pcb.name || pcb.uuid));
  const ready = await eda.dmt_EditorControl.waitForDocumentReady(tabId, 30000);
  if (!ready) throw new Error('PCB document not ready: ' + (pcb.name || pcb.uuid));
  await eda.dmt_EditorControl.activateDocument(tabId);

  let repourRes = true;
  if (repour && eda.pcb_PrimitivePour && typeof eda.pcb_PrimitivePour.rebuildAllCopperRegions === 'function') {
    const poured = await eda.pcb_PrimitivePour.rebuildAllCopperRegions();
    repourRes = Array.isArray(poured);
  }
  if (!repourRes) out.repourOk = false;

  if (eda.pcb_Document && typeof eda.pcb_Document.startCalculatingRatline === 'function') {
    await eda.pcb_Document.startCalculatingRatline();
  }
  let ratCount = -1;
  if (eda.pcb_Document && typeof eda.pcb_Document.getRatlines === 'function') {
    const rats = await eda.pcb_Document.getRatlines();
    if (Array.isArray(rats)) {
      ratCount = rats.length;
    } else if (rats && typeof rats === 'object') {
      if (typeof rats.total === 'number') {
        ratCount = rats.total;
      } else if (Array.isArray(rats.items)) {
        ratCount = rats.items.length + (rats.hasMore ? 1 : 0);
      } else {
        ratCount = -1;
      }
    }
  } else {
    ratCount = -1;
  }
  if (ratCount < 0) {
    out.ratlineTotal = -1;
  } else if (out.ratlineTotal >= 0) {
    out.ratlineTotal += ratCount;
  }

  const drcRaw = await eda.pcb_Drc.check(true, false, true);
  const drcOk = drcRaw === true || (Array.isArray(drcRaw) && drcRaw.length === 0);
  if (!drcOk) out.pcbDrcRaw = drcRaw;

  let detCount = 0;
  let detState = 'passed';
  let detFailedItems = 0;
  if (typeof eda.pcb_Drc.checkDetailed === 'function') {
    const det = await eda.pcb_Drc.checkDetailed({ includeGroups: true });
    if (Array.isArray(det)) {
      detCount = det.length;
      detState = detCount === 0 ? 'passed' : 'failed';
    } else if (det && typeof det === 'object') {
      detState = typeof det.state === 'string' ? det.state : 'incomplete';
      detFailedItems = typeof det.failedItems === 'number' ? det.failedItems : 0;
      if (typeof det.totalCount === 'number') {
        detCount = det.totalCount;
      } else if (Array.isArray(det.violations)) {
        detCount = det.violations.length;
      } else {
        detCount = -1;
      }
    } else {
      detState = 'incomplete';
      detCount = -1;
    }
  } else {
    detState = 'unavailable';
    detCount = -1;
  }
  if (detCount < 0) {
    out.pcbDetailedCount = -1;
  } else if (out.pcbDetailedCount >= 0) {
    out.pcbDetailedCount += detCount;
  }
  if (detState !== 'passed') out.pcbDetailedState = detState;
  out.pcbFailedItems += detFailedItems;
  out.pcbCheckedCount += 1;
  out.pcbChecked = true;
  out.pcbReports.push({
    pcb: pcb.name || pcb.uuid,
    repourOk: repourRes,
    ratlineTotal: ratCount,
    drcOk,
    detCount,
    detState,
    detFailedItems,
  });
}
return out;
""".strip()

        self.cleanup_warnings.clear()
        loc_str = str(project_path).replace("\\", "/")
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
                        location=loc_str,
                    )
                ],
                observations=[
                    Finding(
                        rule_id="CLI-CLEANUP-WARN",
                        severity="P1",
                        category="eda_cli_session",
                        message=w,
                        location=loc_str,
                    )
                    for w in self.cleanup_warnings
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
        sch_expected = int(val.get("schExpectedCount") or 0)
        sch_checked = int(val.get("schCheckedCount") or 0)
        if sch_expected > 0 and sch_checked < sch_expected:
            findings.append(
                Finding(
                    rule_id="CLI-ERC-02",
                    severity="P0",
                    category="official_erc",
                    message=(
                        f"Project expects {sch_expected} schematic page(s) but only {sch_checked} "
                        "completed native sch_Drc (fail-closed)."
                    ),
                    location=str(project_path).replace("\\", "/"),
                    evidence={"schExpectedCount": sch_expected, "schCheckedCount": sch_checked},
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
            if repour and val.get("repourOk") is False:
                findings.append(
                    Finding(
                        rule_id="CLI-REPOUR-01",
                        severity="P0",
                        category="official_drc",
                        message="rebuildAllCopperRegions() failed or returned invalid result during cold reopen.",
                        location=str(project_path).replace("\\", "/"),
                    )
                )
            if not self._drc_passed(val.get("pcbDrcRaw")):
                findings.append(
                    Finding(
                        rule_id="CLI-DRC-01",
                        severity="P0",
                        category="official_drc",
                        message="Official native pcb_Drc.check(true,false,true) did not pass cleanly.",
                        location=str(project_path).replace("\\", "/"),
                        evidence={"pcbDrcRaw": val.get("pcbDrcRaw")},
                    )
                )
            det_cnt = val.get("pcbDetailedCount")
            det_state = val.get("pcbDetailedState")
            det_failed = val.get("pcbFailedItems")
            det_cnt_ok = (not isinstance(det_cnt, bool)) and det_cnt == 0
            det_failed_ok = (not isinstance(det_failed, bool)) and det_failed == 0
            det_state_ok = det_state is not None and str(det_state).lower() == "passed"
            if not (det_cnt_ok and det_failed_ok and det_state_ok):
                findings.append(
                    Finding(
                        rule_id="CLI-DRC-02",
                        severity="P0",
                        category="official_drc",
                        message=(
                            f"Official pcb_Drc.checkDetailed did not pass cleanly "
                            f"(count={det_cnt}, state={det_state!r}, failedItems={det_failed})."
                        ),
                        location=str(project_path).replace("\\", "/"),
                        evidence={
                            "pcbDetailedCount": det_cnt,
                            "pcbDetailedState": det_state,
                            "pcbFailedItems": det_failed,
                        },
                    )
                )
            rat_total = val.get("ratlineTotal")
            if isinstance(rat_total, bool) or rat_total != 0:
                findings.append(
                    Finding(
                        rule_id="CLI-RATLINE-01",
                        severity="P0",
                        category="official_drc",
                        message=f"Unrouted or unverifiable ratlines on cold reopen: ratlineTotal={rat_total}.",
                        location=str(project_path).replace("\\", "/"),
                        evidence={"ratlineTotal": rat_total},
                    )
                )

        observations: list[Finding] = [
            Finding(
                rule_id="CLI-CLEANUP-WARN",
                severity="P1",
                category="eda_cli_session",
                message=w,
                location=str(project_path).replace("\\", "/"),
            )
            for w in self.cleanup_warnings
        ]

        return GateResult(
            gate_id="G5-COLD-REOPEN-DRC",
            title="Official Headless Cold-Reopen ERC/DRC Gate",
            status="FAIL" if findings else "PASS",
            hard_blocking=True,
            findings=findings,
            observations=observations,
            metrics=val,
        )

    def export_manufacture_artifacts(
        self,
        project_path: str | Path,
        out_dir: str | Path,
        *,
        base_name: str = "FabGate_Export",
    ) -> dict[str, str]:
        """Export Gerber ZIP, BOM CSV, and CPL CSV in a dedicated headless session BEFORE any 3D WebGPU call."""
        raw_base = str(base_name)
        if not raw_base or not raw_base.strip() or raw_base in {".", ".."} or any(ch in raw_base for ch in ("/", "\\", ":", "\x00")):
            raise ValueError(f"Invalid export base_name: {base_name!r}")
        safe_base = Path(raw_base).name
        if not safe_base or safe_base in {".", ".."} or safe_base != raw_base:
            raise ValueError(f"Invalid export base_name: {base_name!r}")
        base_name = safe_base
        out = Path(out_dir).resolve()
        out.mkdir(parents=True, exist_ok=True)
        export_js = """
const baseName = String((__CLI__.args && __CLI__.args.baseName) || 'FabGate_Export');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const fileToB64 = async (f) => {
  if (!f) return null;
  const buf = new Uint8Array(await f.arrayBuffer());
  let bin = '';
  for (let i = 0; i < buf.length; i += 8192) bin += String.fromCharCode(...buf.subarray(i, i + 8192));
  return btoa(bin);
};
let proj = null;
for (let i = 0; i < 40; i++) {
  proj = await eda.dmt_Project.getCurrentProjectInfo();
  if (proj && proj.uuid) break;
  await sleep(250);
}
if (!proj || !proj.uuid) throw new Error('Project failed to load for manufacture export');
const projReady = await eda.dmt_Project.waitForReady(proj.uuid, 30000);
if (!projReady) throw new Error('dmt_Project.waitForReady timed out');
const pcbs = (await eda.dmt_Pcb.getAllPcbsInfo()) || [];
if (!pcbs.length) throw new Error('No PCB document found in project');
const tabId = await eda.dmt_EditorControl.openDocument(pcbs[0].uuid);
if (!tabId) throw new Error('Failed to open PCB for manufacture export');
const docReady = await eda.dmt_EditorControl.waitForDocumentReady(tabId, 30000);
if (!docReady) throw new Error('PCB document did not become ready for manufacture export');
await eda.dmt_EditorControl.activateDocument(tabId);
await sleep(400);
if (eda.pcb_PrimitivePour && typeof eda.pcb_PrimitivePour.rebuildAllCopperRegions === 'function') {
  const poured = await eda.pcb_PrimitivePour.rebuildAllCopperRegions();
  if (!Array.isArray(poured)) throw new Error('rebuildAllCopperRegions failed before Gerber export');
  await sleep(300);
}

const gerberF = await eda.pcb_ManufactureData.getGerberFile(
  baseName,
  false,
  'mm',
  { integerNumber: 4, decimalNumber: 5 },
  {
    metallicDrillingInformation: true,
    nonMetallicDrillingInformation: true,
    drillTable: true,
    flyingProbeTestingFile: true,
  }
);
const bomCsvF = await eda.pcb_ManufactureData.getBomFile('BOM_' + baseName, 'csv');
const cplCsvF = await eda.pcb_ManufactureData.getPickAndPlaceFile('CPL_' + baseName, 'csv', 'mm');
return {
  gerberB64: await fileToB64(gerberF),
  bomCsvB64: await fileToB64(bomCsvF),
  cplCsvB64: await fileToB64(cplCsvF),
};
""".strip()

        with self.headless_session(project_path) as sid:
            val = self.invoke_js(sid, export_js, args={"baseName": base_name}, timeout_ms=150000)

        written: dict[str, str] = {}
        mapping = (
            ("gerberB64", "gerber_zip", f"{base_name}_gerber.zip"),
            ("bomCsvB64", "bom_csv", f"BOM_{base_name}.csv"),
            ("cplCsvB64", "cpl_csv", f"CPL_{base_name}.csv"),
        )
        for js_key, out_key, fname in mapping:
            b64_data = (val or {}).get(js_key) if isinstance(val, dict) else None
            if isinstance(b64_data, str) and b64_data:
                fp = out / fname
                fp.write_bytes(base64.b64decode(b64_data))
                written[out_key] = str(fp).replace("\\", "/")
        return written

    def export_2d_3d_previews(
        self,
        project_path: str | Path,
        out_dir: str | Path,
    ) -> dict[str, str]:
        """Export 2D finished preview and 3D render previews in an isolated disposable headless session."""
        if not self.available:
            raise EdaCliError("No supported EasyEDA Pro / JLCEDA Pro desktop CLI (>=4.1.70) available for preview export.")
        out = Path(out_dir).resolve()
        out.mkdir(parents=True, exist_ok=True)
        preview_js = """
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const fileToB64 = async (f) => {
  if (!f) return null;
  const buf = new Uint8Array(await f.arrayBuffer());
  let bin = '';
  for (let i = 0; i < buf.length; i += 8192) bin += String.fromCharCode(...buf.subarray(i, i + 8192));
  return btoa(bin);
};
let proj = null;
for (let i = 0; i < 40; i++) {
  proj = await eda.dmt_Project.getCurrentProjectInfo();
  if (proj && proj.uuid) break;
  await sleep(250);
}
if (!proj || !proj.uuid) throw new Error('Project failed to load for 2D/3D preview');
const projReady = await eda.dmt_Project.waitForReady(proj.uuid, 30000);
if (!projReady) throw new Error('dmt_Project.waitForReady timed out');
const pcbs = (await eda.dmt_Pcb.getAllPcbsInfo()) || [];
if (!pcbs.length) throw new Error('No PCB document found');
const pcbTab = await eda.dmt_EditorControl.openDocument(pcbs[0].uuid);
if (!pcbTab) throw new Error('Failed to open PCB for preview');
const pcbReady = await eda.dmt_EditorControl.waitForDocumentReady(pcbTab, 30000);
if (!pcbReady) throw new Error('PCB document failed to become ready for preview');
await eda.dmt_EditorControl.activateDocument(pcbTab);
await sleep(300);

let pcb2dTopB64 = null;
const tab2d = await eda.dmt_EditorControl.openPcb2DPreview(pcbTab);
if (!tab2d) throw new Error('openPcb2DPreview returned no tab handle');
const ready2d = await eda.dmt_EditorControl.waitForDocumentReady(tab2d, 30000).catch(() => false);
if (!ready2d) throw new Error('2D PCB preview tab failed to become ready');
await eda.dmt_EditorControl.activateDocument(tab2d).catch(() => false);
await sleep(1600);
pcb2dTopB64 = await fileToB64(await eda.dmt_EditorControl.getCurrentRenderedAreaImage(tab2d));
await eda.dmt_EditorControl.closeDocument(tab2d).catch(() => false);

let pcb3dTopB64 = null, pcb3dIsoB64 = null, pcb3dBottomB64 = null;
const tab3d = await eda.dmt_EditorControl.openPcb3DPreview(pcbTab);
if (!tab3d) throw new Error('openPcb3DPreview failed (3D/WebGPU preview tab unavailable in headless environment)');
const ready3d = await eda.dmt_EditorControl.waitForDocumentReady(tab3d, 30000).catch(() => false);
if (!ready3d) throw new Error('3D PCB preview tab failed to become ready');
await eda.dmt_EditorControl.activateDocument(tab3d).catch(() => false);
let lastPt = -1;
for (let i = 0; i < 14; i++) {
  await sleep(800);
  const eng = await eda.pcb_3DPreview.getEngineInfo().catch(() => null);
  if (eng && eng.ptNum > 0 && eng.ptNum === lastPt && i >= 3) break;
  if (eng) lastPt = eng.ptNum;
}
const cam = (await eda.pcb_3DPreview.getCamera().catch(() => null)) || {};
const t = cam.target || { x: 1000, y: 1000, z: 30 };
const dist = Math.max(Math.hypot((cam.position?.x || 3000) - t.x, (cam.position?.y || 3000) - t.y, (cam.position?.z || 3500) - t.z), 2800);

pcb3dTopB64 = await fileToB64(await eda.dmt_EditorControl.getCurrentRenderedAreaImage(tab3d));

await eda.pcb_3DPreview.setCamera({
  position: { x: t.x + dist * 0.55, y: t.y - dist * 0.65, z: t.z + dist * 0.72 },
  target: t,
  up: { x: -0.22, y: 0.84, z: 0.49 },
  isOrth: false,
}).catch(() => false);
await sleep(1400);
pcb3dIsoB64 = await fileToB64(await eda.dmt_EditorControl.getCurrentRenderedAreaImage(tab3d));

await eda.pcb_3DPreview.setCamera({
  position: { x: t.x, y: t.y, z: t.z - dist },
  target: t,
  up: { x: 0, y: 1, z: 0 },
  isOrth: false,
}).catch(() => false);
await sleep(1400);
pcb3dBottomB64 = await fileToB64(await eda.dmt_EditorControl.getCurrentRenderedAreaImage(tab3d));
await eda.dmt_EditorControl.closeDocument(tab3d).catch(() => false);

return { pcb2dTopB64, pcb3dTopB64, pcb3dIsoB64, pcb3dBottomB64 };
""".strip()

        with self.headless_session(project_path) as sid:
            val = self.invoke_js(sid, preview_js, timeout_ms=180000)

        written: dict[str, str] = {}
        mapping = (
            ("pcb2dTopB64", "pcb_2d_top", "pcb_2d_top.png"),
            ("pcb3dTopB64", "pcb_3d_top", "pcb_3d_top.png"),
            ("pcb3dIsoB64", "pcb_3d_iso", "pcb_3d_iso.png"),
            ("pcb3dBottomB64", "pcb_3d_bottom", "pcb_3d_bottom.png"),
        )
        for js_key, out_key, fname in mapping:
            b64_data = (val or {}).get(js_key) if isinstance(val, dict) else None
            if isinstance(b64_data, str) and b64_data:
                fp = out / fname
                fp.write_bytes(base64.b64decode(b64_data))
                written[out_key] = str(fp).replace("\\", "/")
        return written
