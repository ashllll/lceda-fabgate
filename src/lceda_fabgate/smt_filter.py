"""Gate 4B: Pure-SMT CPL filter (`CPL_SMT_ONLY`) protecting low-temp THT & DNP parts.

Deep module supporting real EasyEDA Pro / JLCEDA Pro manufacturing exports out of the box
with zero third-party dependencies:
- Encodings: UTF-16LE / UTF-16BE (EasyEDA Pro default), UTF-8-SIG, UTF-8, GB18030
- Delimiters: Auto-detected TAB (`\\t`) or comma (`,`)
- Formats: `.csv` / `.tsv` AND `.xlsx` (via stdlib `zipfile` + `xml.etree.ElementTree`)
- Authoritative classification order:
  1. `addIntoBom == False` / `addIntoPcb == False` / `DNP` -> Exclude (`DNP`)
  2. Native EasyEDA Pro CPL `SMD` column (`No` / `False` / `否`) -> Exclude (`THT`)
  3. Explicit low-temp reflow blacklist (`H5.7`, `200C`, `200°C`, `PM2.54-1x7PZZ-H5.7`)
  4. Authoritative EDA `ComponentMeta.mount_type == "THT"` (derived from real PCB holes)
  5. Fallback footprint/prefix tokens only when neither `SMD` column nor PCB data exists
     (never falsely excludes SMD `JP*` solder jumpers!)
- Strict reconciliation (`SMT-03`): fails if purified output is empty, disagrees with
  `expected_active_smd_count`, or mismatches optional `bom_path` active SMD set.
"""

from __future__ import annotations

import csv
import io
import re
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from .models import Finding, GateResult
from .wal_parser import ComponentMeta, ProjectSnapshot

DESIGNATOR_COLS = ("Designator", "位号", "RefDes", "Ref")
FOOTPRINT_COLS = ("Footprint", "封装", "Package")
COMMENT_COLS = ("Comment", "Value", "Device", "名称", "值")
SMD_COLS = ("SMD", "贴片", "IsSMD")

LOW_TEMP_REFLOW_KEYWORDS = (
    "H5.7",
    "200C",
    "200°C",
    "PM2.54-1X7PZZ-H5.7",
    "MW254R",
)
FALLBACK_THT_FOOTPRINT_TOKENS = (
    "HDR-TH",
    "CONN-TH",
    "CAP-TH",
    "RES-TH",
    "POGO",
    "PINHEADER",
    "FEMALE-HEADER",
    "DIP-",
    "-TH_",
)
FALLBACK_THT_PREFIXES = ("PG", "JX", "MH")
XLSX_NS = {"main": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}


@dataclass
class FilteredRow:
    designator: str
    reason: str
    row: dict[str, str]


@dataclass
class SmtFilterResult:
    raw_count: int
    smt_only_rows: list[dict[str, str]]
    excluded_rows: list[FilteredRow]
    fieldnames: list[str]
    output_path: str | None = None
    output_xlsx_path: str | None = None
    metrics: dict[str, Any] = field(default_factory=dict)


def _col_letters(idx_zero_based: int) -> str:
    n = idx_zero_based + 1
    chars: list[str] = []
    while n > 0:
        n, rem = divmod(n - 1, 26)
        chars.append(chr(ord("A") + rem))
    return "".join(reversed(chars))


def _col_index_from_ref(cell_ref: str) -> int:
    letters = "".join(ch for ch in cell_ref if ch.isalpha()).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(idx - 1, 0)


def _read_xlsx_table(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    """Read the first worksheet of an `.xlsx` workbook using Python stdlib only."""
    with zipfile.ZipFile(path, "r") as zf:
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in ss_root.findall("main:si", XLSX_NS):
                texts = [t.text or "" for t in si.findall(".//main:t", XLSX_NS)]
                shared_strings.append("".join(texts))

        sheet_candidates = sorted(
            n for n in zf.namelist() if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
        )
        if not sheet_candidates:
            return [], []

        ws_root = ET.fromstring(zf.read(sheet_candidates[0]))
        matrix: list[list[str]] = []
        for row_el in ws_root.findall(".//main:sheetData/main:row", XLSX_NS):
            cells_by_col: dict[int, str] = {}
            max_col = -1
            for c_el in row_el.findall("main:c", XLSX_NS):
                ref = c_el.attrib.get("r", "A1")
                col_idx = _col_index_from_ref(ref)
                max_col = max(max_col, col_idx)
                ctype = c_el.attrib.get("t", "")
                val = ""
                if ctype == "s":
                    v_el = c_el.find("main:v", XLSX_NS)
                    if v_el is not None and v_el.text is not None:
                        s_idx = int(v_el.text)
                        if 0 <= s_idx < len(shared_strings):
                            val = shared_strings[s_idx]
                elif ctype == "inlineStr":
                    texts = [t.text or "" for t in c_el.findall(".//main:t", XLSX_NS)]
                    val = "".join(texts)
                else:
                    v_el = c_el.find("main:v", XLSX_NS)
                    if v_el is not None and v_el.text is not None:
                        val = v_el.text
                cells_by_col[col_idx] = val.strip()
            if max_col >= 0:
                matrix.append([cells_by_col.get(i, "") for i in range(max_col + 1)])

    if not matrix:
        return [], []
    fieldnames = [h.strip() for h in matrix[0]]
    rows: list[dict[str, str]] = []
    for r in matrix[1:]:
        if not any(cell.strip() for cell in r):
            continue
        row_dict = {
            fieldnames[i]: (r[i].strip() if i < len(r) else "")
            for i in range(len(fieldnames))
            if fieldnames[i]
        }
        rows.append(row_dict)
    return fieldnames, rows


def _write_xlsx_table(path: Path, fieldnames: list[str], rows: list[dict[str, str]]) -> None:
    """Write a clean, valid OOXML `.xlsx` workbook using Python stdlib only."""
    path.parent.mkdir(parents=True, exist_ok=True)
    all_rows = [fieldnames] + [[str(r.get(col, "") or "") for col in fieldnames] for r in rows]

    row_xml_parts: list[str] = []
    for r_idx, row_vals in enumerate(all_rows, start=1):
        cell_parts: list[str] = []
        for c_idx, val in enumerate(row_vals):
            ref = f"{_col_letters(c_idx)}{r_idx}"
            escaped = xml_escape(val)
            cell_parts.append(f'<c r="{ref}" t="inlineStr"><is><t>{escaped}</t></is></c>')
        row_xml_parts.append(f'<row r="{r_idx}">{"".join(cell_parts)}</row>')

    sheet_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(row_xml_parts)}</sheetData>'
        "</worksheet>"
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="CPL_SMT_ONLY" sheetId="1" r:id="rId1"/></sheets>'
        "</workbook>"
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )

    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("xl/workbook.xml", workbook_xml)
        zf.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)


def read_tabular_file(path: Path) -> tuple[list[str], list[dict[str, str]], str]:
    """Read `.csv`/`.tsv` (UTF-16LE/BE, UTF-8-SIG, UTF-8, GB18030) or `.xlsx` seamlessly."""
    if path.suffix.lower() == ".xlsx":
        fields, rows = _read_xlsx_table(path)
        return fields, rows, ","

    raw = path.read_bytes()
    text: str | None = None
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = raw.decode("utf-16", errors="replace")
    elif b"\x00" in raw[:200]:
        try:
            text = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            text = raw.decode("utf-16-be", errors="replace")
    else:
        for enc in ("utf-8-sig", "utf-8", "gb18030"):
            try:
                text = raw.decode(enc)
                break
            except UnicodeDecodeError:
                continue
    if text is None:
        text = raw.decode("utf-8", errors="replace")

    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return [], [], ","

    first_line = lines[0]
    delimiter = "\t" if "\t" in first_line else ","
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    fieldnames = [f.strip() for f in (reader.fieldnames or []) if f is not None]
    rows: list[dict[str, str]] = []
    for r in reader:
        cleaned = {
            k.strip(): (v or "").strip()
            for k, v in r.items()
            if k is not None
        }
        if any(cleaned.values()):
            rows.append(cleaned)
    return fieldnames, rows, delimiter


def _pick_col(row: dict[str, str], candidates: tuple[str, ...]) -> str:
    for c in candidates:
        if c in row and row[c] is not None:
            return row[c].strip()
    lower_map = {k.strip().lower(): (v or "").strip() for k, v in row.items()}
    for c in candidates:
        if c.lower() in lower_map:
            return lower_map[c.lower()]
    return ""


def _parse_smd_flag(val: str) -> bool | None:
    s = val.strip().lower()
    if not s:
        return None
    if s in {"no", "false", "0", "n", "否", "tht", "dip"}:
        return False
    if s in {"yes", "true", "1", "y", "是", "smd"}:
        return True
    return None


def _exclusion_reason(
    row: dict[str, str],
    comp_map: dict[str, ComponentMeta],
) -> str | None:
    des = _pick_col(row, DESIGNATOR_COLS)
    fp = _pick_col(row, FOOTPRINT_COLS).upper()
    comment = " ".join(
        filter(None, [_pick_col(row, COMMENT_COLS), row.get("Value", ""), row.get("Device", "")])
    ).upper()
    smd_flag = _parse_smd_flag(_pick_col(row, SMD_COLS))
    comp = comp_map.get(des)

    # 1. Authoritative DNP / non-PCB check
    if comp is not None:
        if not comp.add_into_bom or not comp.add_into_pcb or comp.mount_type == "DNP":
            return "DNP / non-populated (authoritative EDA metadata)"
        fp = fp or comp.footprint.upper()
        comment = (comment + " " + comp.value.upper()).strip()

    if re.search(r"(?:^|[^A-Z0-9])(?:DNP|NO_POP)(?:$|[^A-Z0-9])", comment) or comment.startswith("NC_"):
        return "DNP marker in Comment/Value"

    # 2. Native EasyEDA Pro CPL `SMD` column (`SMD = No`)
    if smd_flag is False:
        return f"Native CPL SMD=No ({fp or des})"

    # 3. Explicit low-temp plastic reflow blacklist (even if someone mis-marked SMD=Yes)
    if any(tok in fp or tok in comment for tok in LOW_TEMP_REFLOW_KEYWORDS):
        return f"Low-temp reflow-sensitive connector ({fp or comment})"

    # 4. Authoritative PCB pad-hole geometry from ProjectSnapshot
    if comp is not None:
        if comp.mount_type == "THT":
            return f"THT pad/drill geometry in EDA project ({comp.footprint or des})"
        if comp.mount_type == "SMD":
            return None

    # 5. If CPL explicitly says SMD=Yes and no project override contradicts it, keep it!
    if smd_flag is True:
        return None

    # 6. Fallback heuristics ONLY when neither ProjectSnapshot nor CPL SMD column is available
    if any(tok in fp for tok in FALLBACK_THT_FOOTPRINT_TOKENS):
        return f"THT footprint keyword matched ({fp})"

    des_u = des.upper()
    if any(
        des_u.startswith(p) and len(des_u) > len(p) and des_u[len(p)].isdigit()
        for p in FALLBACK_THT_PREFIXES
    ):
        return f"THT/Pogo/Mounting designator prefix ({des})"

    return None


def _extract_bom_smd_designators(
    bom_path: Path,
    comp_map: dict[str, ComponentMeta],
    excluded_set: set[str],
) -> set[str]:
    _, bom_rows, _ = read_tabular_file(bom_path)
    smd_set: set[str] = set()
    for r in bom_rows:
        des_field = _pick_col(r, DESIGNATOR_COLS)
        fp = _pick_col(r, FOOTPRINT_COLS).upper()
        val = _pick_col(r, COMMENT_COLS).upper()
        for token in re.split(r"[,;\s]+", des_field):
            d = token.strip()
            if not d or d in excluded_set:
                continue
            comp = comp_map.get(d)
            if comp is not None:
                if comp.add_into_bom and comp.add_into_pcb and comp.mount_type == "SMD":
                    smd_set.add(d)
            else:
                if not any(tok in fp for tok in FALLBACK_THT_FOOTPRINT_TOKENS) and not any(
                    tok in fp or tok in val for tok in LOW_TEMP_REFLOW_KEYWORDS
                ):
                    smd_set.add(d)
    return smd_set


def filter_cpl_to_smt_only(
    cpl_path: str | Path,
    snapshot: ProjectSnapshot | None = None,
    output_csv: str | Path | None = None,
    output_xlsx: str | Path | None = None,
    bom_path: str | Path | None = None,
) -> tuple[SmtFilterResult, GateResult]:
    """Audit raw CPL for THT/DNP contamination, reconcile vs BOM/EDA, and emit `CPL_SMT_ONLY`."""
    src = Path(cpl_path).resolve()
    fieldnames, rows, _ = read_tabular_file(src)

    comp_map: dict[str, ComponentMeta] = {}
    if snapshot is not None:
        for c in snapshot.authoritative_components():
            if c.designator:
                comp_map[c.designator] = c

    kept: list[dict[str, str]] = []
    excluded: list[FilteredRow] = []
    contamination_findings: list[Finding] = []

    for row in rows:
        des = _pick_col(row, DESIGNATOR_COLS)
        reason = _exclusion_reason(row, comp_map)
        if reason is not None:
            excluded.append(FilteredRow(designator=des, reason=reason, row=row))
            contamination_findings.append(
                Finding(
                    rule_id="SMT-02",
                    severity="P0",
                    category="smt_cpl",
                    message=f"Raw CPL contains non-SMT part {des or '<unknown>'}: {reason}.",
                    location=str(src).replace("\\", "/"),
                    designator=des or None,
                    evidence={"reason": reason},
                    autofix_supported=True,
                )
            )
        else:
            kept.append(row)

    out_str: str | None = None
    if output_csv is not None:
        out_p = Path(output_csv).resolve()
        if out_p.suffix.lower() == ".xlsx":
            _write_xlsx_table(out_p, fieldnames, kept)
        else:
            out_p.parent.mkdir(parents=True, exist_ok=True)
            with out_p.open("w", encoding="utf-8-sig", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(kept)
        out_str = str(out_p).replace("\\", "/")

    out_xlsx_str: str | None = None
    if output_xlsx is not None:
        xlsx_p = Path(output_xlsx).resolve()
        _write_xlsx_table(xlsx_p, fieldnames, kept)
        out_xlsx_str = str(xlsx_p).replace("\\", "/")

    expected_smd: int | None = None
    expected_smd_set: set[str] = set()
    if snapshot is not None and snapshot.authoritative_components():
        expected_smd_set = {
            c.designator
            for c in snapshot.authoritative_components()
            if c.designator and c.add_into_bom and c.add_into_pcb and c.mount_type == "SMD"
        }
        expected_smd = len(expected_smd_set)

    kept_set = {_pick_col(r, DESIGNATOR_COLS) for r in kept if _pick_col(r, DESIGNATOR_COLS)}
    excluded_set = {e.designator for e in excluded if e.designator}

    reconcile_findings: list[Finding] = []
    if len(kept) == 0:
        reconcile_findings.append(
            Finding(
                rule_id="SMT-03",
                severity="P0",
                category="smt_reconcile",
                message="Purified CPL contains 0 SMD parts (empty output or corrupted CPL table).",
                location=str(src).replace("\\", "/"),
            )
        )

    if expected_smd is not None and len(kept) != expected_smd:
        missing_in_cpl = sorted(expected_smd_set - kept_set)
        extra_in_cpl = sorted(kept_set - expected_smd_set)
        reconcile_findings.append(
            Finding(
                rule_id="SMT-03",
                severity="P0",
                category="smt_reconcile",
                message=(
                    f"CPL_SMT_ONLY count ({len(kept)}) != authoritative active SMD count ({expected_smd}); "
                    f"missing={missing_in_cpl[:10]}, extra={extra_in_cpl[:10]}."
                ),
                location=out_str or str(src).replace("\\", "/"),
                evidence={"missing_in_cpl": missing_in_cpl, "extra_in_cpl": extra_in_cpl},
            )
        )

    bom_smd_count: int | None = None
    if bom_path is not None:
        bp = Path(bom_path).resolve()
        if bp.is_file():
            bom_smd_set = _extract_bom_smd_designators(bp, comp_map, excluded_set)
            bom_smd_count = len(bom_smd_set)
            if bom_smd_set != kept_set:
                missing = sorted(bom_smd_set - kept_set)
                extra = sorted(kept_set - bom_smd_set)
                reconcile_findings.append(
                    Finding(
                        rule_id="SMT-03",
                        severity="P0",
                        category="smt_reconcile",
                        message=(
                            f"BOM active SMD set ({len(bom_smd_set)}) != CPL_SMT_ONLY set ({len(kept_set)}); "
                            f"missing_in_cpl={missing[:10]}, extra_in_cpl={extra[:10]}."
                        ),
                        location=str(bp).replace("\\", "/"),
                        evidence={"missing_in_cpl": missing, "extra_in_cpl": extra},
                    )
                )

    metrics = {
        "raw_cpl_rows": len(rows),
        "smt_only_rows": len(kept),
        "excluded_non_smt_rows": len(excluded),
        "expected_active_smd_count": expected_smd,
        "bom_active_smd_count": bom_smd_count,
        "output_cpl_path": out_str,
        "output_xlsx_path": out_xlsx_str,
    }
    res = SmtFilterResult(
        raw_count=len(rows),
        smt_only_rows=kept,
        excluded_rows=excluded,
        fieldnames=fieldnames,
        output_path=out_str,
        output_xlsx_path=out_xlsx_str,
        metrics=metrics,
    )

    wrote_purified = output_csv is not None or output_xlsx is not None
    if wrote_purified:
        gate = GateResult(
            gate_id="G4-SMT-CPL",
            title="Pure-SMT CPL Purification & BOM Reconciliation Gate",
            status="FAIL" if reconcile_findings else "PASS",
            hard_blocking=True,
            findings=reconcile_findings,
            observations=[
                Finding(
                    rule_id="SMT-02-PURIFIED",
                    severity="INFO",
                    category="smt_cpl",
                    message=(
                        f"Purified CPL written to {out_str or out_xlsx_str}: kept {len(kept)} SMD part(s), "
                        f"excluded {len(excluded)} THT/DNP part(s)."
                    ),
                    location=out_str or out_xlsx_str,
                    evidence={"excluded_designators": [e.designator for e in excluded]},
                )
            ],
            metrics=metrics,
        )
    else:
        all_findings = contamination_findings + reconcile_findings
        gate = GateResult(
            gate_id="G4-SMT-CPL",
            title="Pure-SMT CPL Contamination & Reconciliation Audit",
            status="FAIL" if all_findings else "PASS",
            hard_blocking=True,
            findings=all_findings,
            metrics=metrics,
        )

    return res, gate
