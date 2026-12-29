"""Gate 4B: Pure-SMT CPL filter (`CPL_SMT_ONLY`) protecting low-temp THT & DNP parts.

Deep module supporting real EasyEDA Pro / JLCEDA Pro manufacturing exports out of the box
with zero third-party dependencies:
- Encodings: UTF-16LE / UTF-16BE (with or without BOM), UTF-8-SIG, UTF-8, GB18030
- Delimiters: Auto-detected TAB (`\\t`), semicolon (`;`), or comma (`,`)
- Formats: `.csv` / `.tsv` AND `.xlsx` (Transitional & Strict OOXML via stdlib `zipfile` + `ET`)
- Strict 1:1 designator-set reconciliation (`SMT-03`): fails on empty output, duplicate
  designators, designator set mismatch against EDA active reflow SMD parts, or independent
  BOM active SMD designator set mismatch (with `R1-R4` range expansion).
"""

from __future__ import annotations

import csv
import io
import posixpath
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
DNP_MARKER_RE = re.compile(
    r"(?:^|[^A-Z0-9])(?:DNP|DNI|NO_POP|NOPOP|DO\s+NOT\s+POPULATE)(?:$|[^A-Z0-9])|不贴|空贴",
    re.IGNORECASE,
)
XML_ILLEGAL_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
DES_RANGE_RE = re.compile(r"^([A-Za-z_]+)(\d+)\s*[-~]\s*([A-Za-z_]*)(\d+)$")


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
    if not letters:
        return -1
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(idx - 1, 0)


def _local_tag(el: ET.Element) -> str:
    tag = el.tag
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _collect_si_text_excluding_rph(el: ET.Element) -> str:
    """Extract text from OOXML `<si>` or `<is>` while skipping `<rPh>` phonetic runs."""
    parts: list[str] = []
    for child in el:
        ctag = _local_tag(child)
        if ctag == "rPh":
            continue
        if ctag == "t":
            parts.append(child.text or "")
        else:
            parts.append(_collect_si_text_excluding_rph(child))
    return "".join(parts)


def _resolve_first_sheet_path(zf: zipfile.ZipFile) -> str | None:
    names = set(zf.namelist())
    if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" in names:
        try:
            rels_root = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            rid_to_target: dict[str, str] = {}
            for rel_el in rels_root:
                if _local_tag(rel_el) == "Relationship":
                    rid = rel_el.attrib.get("Id", "")
                    tgt = rel_el.attrib.get("Target", "")
                    if rid and tgt:
                        stripped_tgt = tgt.lstrip("/")
                        norm = (
                            posixpath.normpath(stripped_tgt)
                            if stripped_tgt.startswith("xl/")
                            else posixpath.normpath(posixpath.join("xl", stripped_tgt))
                        )
                        rid_to_target[rid] = norm
            wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
            for el in wb_root.iter():
                if _local_tag(el) == "sheet":
                    for attr_k, attr_v in el.attrib.items():
                        if attr_k.endswith("id") and attr_v in rid_to_target:
                            cand = rid_to_target[attr_v]
                            if cand in names:
                                return cand
        except Exception:  # noqa: BLE001
            pass

    def _nat_key(s: str) -> list[Any]:
        return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", s)]

    sheet_candidates = sorted(
        (n for n in names if n.startswith("xl/worksheets/") and n.endswith(".xml")),
        key=_nat_key,
    )
    return sheet_candidates[0] if sheet_candidates else None


def _read_xlsx_table(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    """Read the first worksheet of an `.xlsx` workbook (Transitional or Strict OOXML) using stdlib only."""
    with zipfile.ZipFile(path, "r") as zf:
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for child in ss_root:
                if _local_tag(child) == "si":
                    shared_strings.append(_collect_si_text_excluding_rph(child))

        sheet_path = _resolve_first_sheet_path(zf)
        if not sheet_path:
            return [], []

        ws_root = ET.fromstring(zf.read(sheet_path))
        matrix: list[list[str]] = []
        for row_el in ws_root.iter():
            if _local_tag(row_el) != "row":
                continue
            cells_by_col: dict[int, str] = {}
            max_col = -1
            next_col = 0
            for c_el in row_el:
                if _local_tag(c_el) != "c":
                    continue
                ref = c_el.attrib.get("r", "")
                parsed_col = _col_index_from_ref(ref) if ref else -1
                col_idx = parsed_col if parsed_col >= 0 else next_col
                next_col = col_idx + 1
                max_col = max(max_col, col_idx)

                ctype = c_el.attrib.get("t", "")
                val = ""
                if ctype == "s":
                    v_el = next((ch for ch in c_el if _local_tag(ch) == "v"), None)
                    if v_el is not None and v_el.text is not None:
                        try:
                            s_idx = int(v_el.text.strip())
                            if 0 <= s_idx < len(shared_strings):
                                val = shared_strings[s_idx]
                        except ValueError:
                            val = ""
                elif ctype == "inlineStr":
                    is_el = next((ch for ch in c_el if _local_tag(ch) == "is"), c_el)
                    val = _collect_si_text_excluding_rph(is_el)
                else:
                    v_el = next((ch for ch in c_el if _local_tag(ch) == "v"), None)
                    if v_el is not None and v_el.text is not None:
                        val = v_el.text
                cells_by_col[col_idx] = val.strip()
            if max_col >= 0:
                matrix.append([cells_by_col.get(i, "") for i in range(max_col + 1)])

    if not matrix:
        return [], []
    raw_headers = [h.strip() for h in matrix[0]]
    valid_cols = [(i, h) for i, h in enumerate(raw_headers) if h]
    fieldnames = [h for _, h in valid_cols]
    rows: list[dict[str, str]] = []
    for r in matrix[1:]:
        if not any(cell.strip() for cell in r):
            continue
        row_dict = {h: (r[i].strip() if i < len(r) else "") for i, h in valid_cols}
        if any(row_dict.values()):
            rows.append(row_dict)
    return fieldnames, rows


def _write_xlsx_table(path: Path, fieldnames: list[str], rows: list[dict[str, str]]) -> None:
    """Write a clean, valid OOXML `.xlsx` workbook using Python stdlib only."""
    path.parent.mkdir(parents=True, exist_ok=True)
    clean_fields = [f for f in fieldnames if f]
    all_rows = [clean_fields] + [[str(r.get(col, "") or "") for col in clean_fields] for r in rows]

    row_xml_parts: list[str] = []
    for r_idx, row_vals in enumerate(all_rows, start=1):
        cell_parts: list[str] = []
        for c_idx, val in enumerate(row_vals):
            ref = f"{_col_letters(c_idx)}{r_idx}"
            sanitized = XML_ILLEGAL_CTRL_RE.sub("", val)
            escaped = xml_escape(sanitized)
            space_attr = ' xml:space="preserve"' if sanitized != sanitized.strip() else ""
            cell_parts.append(f'<c r="{ref}" t="inlineStr"><is><t{space_attr}>{escaped}</t></is></c>')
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


def _decode_csv_bytes(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    sample = raw[:400]
    if b"\x00" in sample:
        even_nulls = sum(1 for i in range(0, len(sample), 2) if sample[i] == 0)
        odd_nulls = sum(1 for i in range(1, len(sample), 2) if sample[i] == 0)
        enc = "utf-16-be" if even_nulls > odd_nulls else "utf-16-le"
        return raw.decode(enc, errors="replace")
    for enc in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def read_tabular_file(path: Path) -> tuple[list[str], list[dict[str, str]], str]:
    """Read `.csv`/`.tsv` (UTF-16LE/BE, UTF-8-SIG, UTF-8, GB18030; TAB/`;`/`,`) or `.xlsx`."""
    if path.suffix.lower() == ".xlsx":
        fields, rows = _read_xlsx_table(path)
        return fields, rows, ","

    text = _decode_csv_bytes(path.read_bytes())
    non_empty_lines = [ln for ln in text.splitlines() if ln.strip()]
    if not non_empty_lines:
        return [], [], ","

    first_line = non_empty_lines[0]
    if "\t" in first_line:
        delimiter = "\t"
    elif first_line.count(";") > first_line.count(","):
        delimiter = ";"
    else:
        delimiter = ","

    trimmed_text = "\n".join(non_empty_lines)
    reader = csv.DictReader(io.StringIO(trimmed_text), delimiter=delimiter)
    fieldnames = [f.strip() for f in (reader.fieldnames or []) if f is not None and f.strip()]
    rows: list[dict[str, str]] = []
    for r in reader:
        cleaned = {k.strip(): (v or "").strip() for k, v in r.items() if k is not None and k.strip()}
        if any(cleaned.values()):
            rows.append(cleaned)
    return fieldnames, rows, delimiter


def _pick_col(row: dict[str, str], candidates: tuple[str, ...]) -> str:
    lower_map = {k.strip().lower(): (v or "").strip() for k, v in row.items()}
    for c in candidates:
        if c in row and row[c] is not None and row[c].strip():
            return row[c].strip()
        lv = lower_map.get(c.lower(), "")
        if lv:
            return lv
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


def _is_comp_low_temp_or_non_smt(comp: ComponentMeta) -> bool:
    blob = " ".join([comp.footprint, comp.value, comp.manufacturer_part, comp.device_name]).upper()
    if any(tok in blob for tok in LOW_TEMP_REFLOW_KEYWORDS):
        return True
    if DNP_MARKER_RE.search(blob) or comp.value.strip().upper() == "NC":
        return True
    return False


def _exclusion_reason(
    row: dict[str, str],
    comp_map: dict[str, ComponentMeta],
) -> str | None:
    des = _pick_col(row, DESIGNATOR_COLS)
    fp = _pick_col(row, FOOTPRINT_COLS).upper()
    raw_comment = _pick_col(row, COMMENT_COLS)
    raw_value = str(row.get("Value", "") or "")
    raw_device = str(row.get("Device", "") or "")
    comment = " ".join(filter(None, [raw_comment, raw_value, raw_device])).upper()
    smd_flag = _parse_smd_flag(_pick_col(row, SMD_COLS))
    comp = comp_map.get(des)

    comp_blob = ""
    if comp is not None:
        if not comp.add_into_bom or not comp.add_into_pcb or comp.mount_type == "DNP":
            return "DNP / non-populated (authoritative EDA metadata)"
        comp_blob = " ".join([comp.footprint, comp.value, comp.manufacturer_part, comp.device_name]).upper()

    combined_text = f"{fp} {comment} {comp_blob}".strip()
    is_nc_marker = (
        raw_comment.strip().upper() == "NC"
        or raw_value.strip().upper() == "NC"
        or (comp is not None and comp.value.strip().upper() == "NC")
    )
    if DNP_MARKER_RE.search(combined_text) or is_nc_marker:
        return "DNP marker in Comment/Value"

    if smd_flag is False:
        return f"Native CPL SMD=No ({fp or des})"

    if any(tok in combined_text for tok in LOW_TEMP_REFLOW_KEYWORDS):
        return f"Low-temp reflow-sensitive connector ({fp or comment})"

    if comp is not None:
        if comp.mount_type == "THT":
            return f"THT pad/drill geometry in EDA project ({comp.footprint or des})"
        if comp.mount_type == "SMD":
            return None

    if smd_flag is True:
        return None

    if any(tok in fp for tok in FALLBACK_THT_FOOTPRINT_TOKENS):
        return f"THT footprint keyword matched ({fp})"

    des_u = des.upper()
    if any(
        des_u.startswith(p) and len(des_u) > len(p) and des_u[len(p)].isdigit()
        for p in FALLBACK_THT_PREFIXES
    ):
        return f"THT/Pogo/Mounting designator prefix ({des})"

    return None


def _expand_designator_token(token: str) -> list[str]:
    t = token.strip()
    if not t:
        return []
    m = DES_RANGE_RE.match(t)
    if m:
        prefix = m.group(1)
        end_prefix = m.group(3)
        if end_prefix and end_prefix.upper() != prefix.upper():
            return [t]
        start_s, end_s = m.group(2), m.group(4)
        start, end = int(start_s), int(end_s)
        pad_width = len(start_s) if start_s.startswith("0") and len(start_s) == len(end_s) else 0
        if 0 <= end - start <= 500:
            if pad_width:
                return [f"{prefix}{i:0{pad_width}d}" for i in range(start, end + 1)]
            return [f"{prefix}{i}" for i in range(start, end + 1)]
    return [t]


def _extract_bom_smd_designators(
    bom_path: Path,
    comp_map: dict[str, ComponentMeta],
) -> set[str]:
    """Independently derive expected active SMD designators from BOM (never circularly subtracting CPL exclusions!)."""
    _, bom_rows, _ = read_tabular_file(bom_path)
    smd_set: set[str] = set()
    for r in bom_rows:
        des_field = _pick_col(r, DESIGNATOR_COLS)
        fp = _pick_col(r, FOOTPRINT_COLS).upper()
        val = _pick_col(r, COMMENT_COLS).upper()
        smd_col = _parse_smd_flag(_pick_col(r, SMD_COLS))
        row_blob = f"{fp} {val}"
        if DNP_MARKER_RE.search(row_blob) or val.strip() == "NC" or smd_col is False:
            continue

        normalized_des = re.sub(r"\s*([-~])\s*", r"\1", des_field)
        for raw_tok in re.split(r"[,;\s]+", normalized_des):
            for d in _expand_designator_token(raw_tok):
                if not d:
                    continue
                comp = comp_map.get(d)
                if comp is not None:
                    if (
                        comp.add_into_bom
                        and comp.add_into_pcb
                        and comp.mount_type == "SMD"
                        and not _is_comp_low_temp_or_non_smt(comp)
                    ):
                        smd_set.add(d)
                else:
                    des_u = d.upper()
                    is_tht_prefix = any(
                        des_u.startswith(p) and len(des_u) > len(p) and des_u[len(p)].isdigit()
                        for p in FALLBACK_THT_PREFIXES
                    )
                    if (
                        not is_tht_prefix
                        and not any(tok in fp for tok in FALLBACK_THT_FOOTPRINT_TOKENS)
                        and not any(tok in row_blob for tok in LOW_TEMP_REFLOW_KEYWORDS)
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
    """Audit raw CPL for THT/DNP contamination, reconcile 1:1 vs BOM/EDA, and emit `CPL_SMT_ONLY`."""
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
        out_str = str(out_p).replace("\\", "/"),
        out_str = out_str[0]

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
            if c.designator
            and c.add_into_bom
            and c.add_into_pcb
            and c.mount_type == "SMD"
            and not _is_comp_low_temp_or_non_smt(c)
        }
        expected_smd = len(expected_smd_set)

    kept_des_list = [_pick_col(r, DESIGNATOR_COLS) for r in kept]
    kept_set = {d for d in kept_des_list if d}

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
    elif len(kept_set) != len(kept):
        reconcile_findings.append(
            Finding(
                rule_id="SMT-03",
                severity="P0",
                category="smt_reconcile",
                message=f"Purified CPL has duplicate or empty designators (rows={len(kept)}, unique_designators={len(kept_set)}).",
                location=out_str or str(src).replace("\\", "/"),
            )
        )

    if expected_smd is not None and (len(kept) != expected_smd or kept_set != expected_smd_set):
        missing_in_cpl = sorted(expected_smd_set - kept_set)
        extra_in_cpl = sorted(kept_set - expected_smd_set)
        reconcile_findings.append(
            Finding(
                rule_id="SMT-03",
                severity="P0",
                category="smt_reconcile",
                message=(
                    f"CPL_SMT_ONLY set ({len(kept)}) != authoritative active SMD set ({expected_smd}); "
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
            bom_smd_set = _extract_bom_smd_designators(bp, comp_map)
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
        else:
            reconcile_findings.append(
                Finding(
                    rule_id="SMT-00-MISSING-BOM",
                    severity="P0",
                    category="smt_input",
                    message=f"Specified BOM file does not exist: {bp}",
                    location=str(bp).replace("\\", "/"),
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
