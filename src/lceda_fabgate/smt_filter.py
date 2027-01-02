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
from .wal_parser import ComponentMeta, ProjectSnapshot, is_dnp_component_attrs

DESIGNATOR_COLS = ("Designator", "位号", "RefDes", "Ref")
FOOTPRINT_COLS = ("Footprint", "封装", "Package", "Supplier Footprint")
COMMENT_COLS = ("Comment", "Value", "Device", "Manufacturer Part", "MPN", "Supplier Part", "LCSC Part", "名称", "值", "型号")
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
LCSC_POGO_FP_RE = re.compile(r"(?:\bSMD-1_BD\d+(?:\.\d+)?-D\d+(?:\.\d+)?|\bYZ1604\d*)", re.IGNORECASE)
FALLBACK_THT_PREFIXES = ("PG", "JX", "MH")
DNP_MARKER_RE = re.compile(
    r"(?:^|[^A-Z0-9])(?:DNP|DNI|NO_POP|NOPOP|DO\s+NOT\s+POPULATE)(?:$|[^A-Z0-9])|不贴|空贴",
    re.IGNORECASE,
)
XML_ILLEGAL_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
DES_SIDE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*[A-Za-z_]|[A-Za-z_])(\d+)$")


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
    lower_map = {n.lower(): n for n in zf.namelist()}
    wb_key = lower_map.get("xl/workbook.xml")
    rels_key = lower_map.get("xl/_rels/workbook.xml.rels")
    if wb_key and rels_key:
        try:
            rels_root = ET.fromstring(zf.read(rels_key))
            rid_to_target: dict[str, str] = {}
            for rel_el in rels_root:
                if _local_tag(rel_el) == "Relationship":
                    rid = rel_el.attrib.get("Id", "")
                    tgt = rel_el.attrib.get("Target", "")
                    if rid and tgt:
                        stripped_tgt = tgt.lstrip("/")
                        norm = (
                            posixpath.normpath(stripped_tgt)
                            if stripped_tgt.lower().startswith("xl/")
                            else posixpath.normpath(posixpath.join("xl", stripped_tgt))
                        )
                        rid_to_target[rid] = norm.lower()
            wb_root = ET.fromstring(zf.read(wb_key))
            for el in wb_root.iter():
                if _local_tag(el) == "sheet":
                    for attr_k, attr_v in el.attrib.items():
                        if attr_k.endswith("id") and attr_v in rid_to_target:
                            cand_low = rid_to_target[attr_v]
                            if cand_low in lower_map:
                                return lower_map[cand_low]
        except Exception:  # noqa: BLE001
            pass

    def _nat_key(s: str) -> list[Any]:
        return [int(t) if t.isdigit() else t.lower() for t in re.split(r"(\d+)", s)]

    sheet_candidates = sorted(
        (n for n in zf.namelist() if n.lower().startswith("xl/worksheets/") and n.lower().endswith(".xml")),
        key=_nat_key,
    )
    return sheet_candidates[0] if sheet_candidates else None


def _read_xlsx_table(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    """Read the first worksheet of an `.xlsx` workbook (Transitional or Strict OOXML) using stdlib only."""
    with zipfile.ZipFile(path, "r") as zf:
        lower_map = {n.lower(): n for n in zf.namelist()}
        shared_strings: list[str] = []
        ss_key = lower_map.get("xl/sharedstrings.xml")
        if ss_key:
            ss_root = ET.fromstring(zf.read(ss_key))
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
    des_lows = {c.lower() for c in DESIGNATOR_COLS}
    header_idx = 0
    for idx_r in range(min(len(matrix), 10)):
        if any(cell.strip().lower() in des_lows for cell in matrix[idx_r]):
            header_idx = idx_r
            break
    raw_headers = [h.strip() for h in matrix[header_idx]]
    valid_cols = [(i, h) for i, h in enumerate(raw_headers) if h]
    fieldnames = [h for _, h in valid_cols]
    rows: list[dict[str, str]] = []
    for r in matrix[header_idx + 1 :]:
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


def _detect_csv_delimiter(line: str) -> str:
    """Count unquoted TAB, semicolon, and comma delimiters so commas inside quotes never fool detection."""
    in_quotes = False
    counts = {"\t": 0, ";": 0, ",": 0}
    for ch in line:
        if ch == '"':
            in_quotes = not in_quotes
        elif not in_quotes and ch in counts:
            counts[ch] += 1
    if counts["\t"] > 0:
        return "\t"
    if counts[";"] > counts[","]:
        return ";"
    return ","


def read_tabular_file(path: str | Path) -> tuple[list[str], list[dict[str, str]], str]:
    """Read `.csv`/`.tsv` (UTF-16LE/BE, UTF-8-SIG, UTF-8, GB18030; TAB/`;`/`,`) or `.xlsx`."""
    path = Path(path)
    if path.suffix.lower() == ".xlsx":
        fields, rows = _read_xlsx_table(path)
        return fields, rows, ","

    text = _decode_csv_bytes(path.read_bytes())
    non_empty_lines = [ln for ln in text.splitlines() if ln.strip()]
    if not non_empty_lines:
        return [], [], ","

    des_lows = {c.lower() for c in DESIGNATOR_COLS}
    header_idx = 0
    for idx_l in range(min(len(non_empty_lines), 10)):
        delim_cand = _detect_csv_delimiter(non_empty_lines[idx_l])
        cells = next(csv.reader([non_empty_lines[idx_l]], delimiter=delim_cand), [])
        if any(c.strip().lower() in des_lows for c in cells):
            header_idx = idx_l
            break

    header_line = non_empty_lines[header_idx]
    delimiter = _detect_csv_delimiter(header_line)

    trimmed_text = "\n".join(non_empty_lines[header_idx:])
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


def _collect_cols(row: dict[str, str], candidates: tuple[str, ...]) -> list[str]:
    cand_lows = {c.lower() for c in candidates}
    out: list[str] = []
    for k, v in row.items():
        if k and k.strip().lower() in cand_lows and v and v.strip():
            out.append(v.strip())
    return out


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
    if is_dnp_component_attrs(comp.add_into_bom, comp.value, comp.attrs):
        return True
    blob = " ".join(
        [
            comp.footprint,
            comp.value,
            comp.manufacturer_part,
            comp.device_name,
            str(comp.attrs.get("Comment") or ""),
            str(comp.attrs.get("Name") or ""),
        ]
    ).upper()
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
    text_fields = _collect_cols(row, COMMENT_COLS)
    comment = " ".join(text_fields).upper()
    smd_flag = _parse_smd_flag(_pick_col(row, SMD_COLS))
    comp = comp_map.get(des)

    comp_blob = ""
    if comp is not None:
        if (
            not comp.add_into_bom
            or not comp.add_into_pcb
            or comp.mount_type == "DNP"
            or is_dnp_component_attrs(comp.add_into_bom, comp.value, comp.attrs)
        ):
            return "DNP / non-populated (authoritative EDA metadata)"
        comp_blob = " ".join(
            [
                comp.footprint,
                comp.value,
                comp.manufacturer_part,
                comp.device_name,
                str(comp.attrs.get("Comment") or ""),
                str(comp.attrs.get("Name") or ""),
            ]
        ).upper()

    combined_text = f"{fp} {comment} {comp_blob}".strip()
    is_nc_marker = any(tf.strip().upper() == "NC" for tf in text_fields) or (
        comp is not None and comp.value.strip().upper() == "NC"
    )
    if DNP_MARKER_RE.search(combined_text) or is_nc_marker:
        return "DNP marker in Comment/Value"

    if any(tok in combined_text for tok in LOW_TEMP_REFLOW_KEYWORDS):
        return f"Low-temp reflow-sensitive connector ({fp or comment})"

    # Authoritative EDA pad/hole classification takes precedence over native CPL `SMD=No`
    # so hybrid SMD+THT connectors (e.g. 16P SMD USB-C with THT shield legs) stay in CPL_SMT_ONLY!
    if comp is not None:
        if comp.mount_type == "THT":
            return f"THT pad/drill geometry in EDA project ({comp.footprint or des})"
        if comp.mount_type == "SMD":
            return None

    if smd_flag is False:
        return f"Native CPL SMD=No ({fp or des})"

    if LCSC_POGO_FP_RE.search(combined_text):
        return f"Spring pogo pin footprint/MPN ({fp or des})"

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
    parts = re.split(r"\s*[-~]\s*", t, maxsplit=1)
    if len(parts) == 2:
        m_left = DES_SIDE_RE.match(parts[0])
        if m_left:
            prefix, start_s = m_left.group(1), m_left.group(2)
            end_s: str | None = None
            if re.fullmatch(r"\d+", parts[1]):
                end_s = parts[1]
            else:
                m_right = DES_SIDE_RE.match(parts[1])
                if m_right and m_right.group(1).upper() == prefix.upper():
                    end_s = m_right.group(2)
            if end_s is not None:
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
) -> tuple[set[str], list[str]]:
    """Independently derive expected active SMD designators (and any duplicates) from BOM."""
    _, bom_rows, _ = read_tabular_file(bom_path)
    smd_set: set[str] = set()
    duplicates: list[str] = []
    for r in bom_rows:
        des_field = _pick_col(r, DESIGNATOR_COLS)
        fp = _pick_col(r, FOOTPRINT_COLS).upper()
        text_fields = _collect_cols(r, COMMENT_COLS)
        val_blob = " ".join(text_fields).upper()
        smd_col = _parse_smd_flag(_pick_col(r, SMD_COLS))
        row_blob = f"{fp} {val_blob}".strip()
        if DNP_MARKER_RE.search(row_blob) or any(tf.strip().upper() == "NC" for tf in text_fields):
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
                        and not any(tok in row_blob for tok in LOW_TEMP_REFLOW_KEYWORDS)
                    ):
                        if d in smd_set and d not in duplicates:
                            duplicates.append(d)
                        smd_set.add(d)
                else:
                    if smd_col is False or LCSC_POGO_FP_RE.search(row_blob):
                        continue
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
                        if d in smd_set and d not in duplicates:
                            duplicates.append(d)
                        smd_set.add(d)
    return smd_set, duplicates


def filter_cpl_to_smt_only(
    cpl_path: str | Path,
    snapshot: ProjectSnapshot | None = None,
    output_csv: str | Path | None = None,
    output_xlsx: str | Path | None = None,
    bom_path: str | Path | None = None,
) -> tuple[SmtFilterResult, GateResult]:
    """Audit raw CPL for THT/DNP contamination, reconcile 1:1 vs BOM/EDA, and emit `CPL_SMT_ONLY`."""
    src = Path(cpl_path).resolve()
    if not src.is_file():
        empty_res = SmtFilterResult(raw_count=0, smt_only_rows=[], excluded_rows=[], fieldnames=[])
        return empty_res, GateResult(
            gate_id="G4-SMT-CPL",
            title="Pure-SMT CPL Contamination & Reconciliation Audit",
            status="FAIL",
            hard_blocking=True,
            findings=[
                Finding(
                    rule_id="SMT-00-MISSING-CPL",
                    severity="P0",
                    category="smt_input",
                    message=f"Specified CPL file does not exist: {src}",
                    location=str(src).replace("\\", "/"),
                )
            ],
        )
    try:
        fieldnames, rows, _ = read_tabular_file(src)
    except Exception as exc:  # noqa: BLE001
        empty_res = SmtFilterResult(raw_count=0, smt_only_rows=[], excluded_rows=[], fieldnames=[])
        return empty_res, GateResult(
            gate_id="G4-SMT-CPL",
            title="Pure-SMT CPL Contamination & Reconciliation Audit",
            status="FAIL",
            hard_blocking=True,
            findings=[
                Finding(
                    rule_id="SMT-00-CORRUPT-CPL",
                    severity="P0",
                    category="smt_input",
                    message=f"Failed to parse CPL file '{src.name}': {exc}",
                    location=str(src).replace("\\", "/"),
                )
            ],
        )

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
            try:
                bom_smd_set, bom_dups = _extract_bom_smd_designators(bp, comp_map)
            except Exception as exc:  # noqa: BLE001
                bom_smd_set, bom_dups = set(), []
                reconcile_findings.append(
                    Finding(
                        rule_id="SMT-00-CORRUPT-BOM",
                        severity="P0",
                        category="smt_input",
                        message=f"Failed to parse BOM file '{bp.name}': {exc}",
                        location=str(bp).replace("\\", "/"),
                    )
                )
            else:
                bom_smd_count = len(bom_smd_set)
                if bom_dups:
                    reconcile_findings.append(
                        Finding(
                            rule_id="SMT-03",
                            severity="P0",
                            category="smt_reconcile",
                            message=f"BOM contains duplicate active SMD designator(s): {bom_dups[:10]}.",
                            location=str(bp).replace("\\", "/"),
                            evidence={"duplicate_bom_designators": bom_dups},
                        )
                    )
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
