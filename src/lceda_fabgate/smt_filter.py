"""Gate 4B: Pure-SMT CPL filter (`CPL_SMT_ONLY`) protecting low-temp THT & DNP parts.

Reads a full Pick-and-Place / CPL CSV exported by EasyEDA Pro, cross-references
authoritative project component metadata (`addIntoBom`, DNP, THT / low-temp headers /
spring pogo pins), flags any forbidden components present in the raw CPL, and outputs
a purified `CPL_SMT_ONLY.csv` ready for JLCPCB SMT assembly.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import Finding, GateResult
from .wal_parser import ComponentMeta, ProjectSnapshot

DESIGNATOR_COLS = ("Designator", "位号", "RefDes", "Ref")
FOOTPRINT_COLS = ("Footprint", "封装", "Package")
COMMENT_COLS = ("Comment", "Value", "名称", "值")

LOW_TEMP_OR_THT_KEYWORDS = (
    "H5.7",
    "200C",
    "200°C",
    "HDR-TH",
    "CONN-TH",
    "POGO",
    "PINHEADER",
    "FEMALE-HEADER",
    "DIP",
    "-TH",
    "THT",
)
THT_DESIGNATOR_PREFIXES = ("PG", "JX", "MH", "JP")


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
    metrics: dict[str, Any] = field(default_factory=dict)


def _read_csv_auto_encoding(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    raw = path.read_bytes()
    text: str | None = None
    for enc in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        text = raw.decode("utf-8", errors="replace")

    reader = csv.DictReader(io.StringIO(text))
    fieldnames = list(reader.fieldnames or [])
    rows = [dict(r) for r in reader if any((v or "").strip() for v in r.values())]
    return fieldnames, rows


def _pick_col(row: dict[str, str], candidates: tuple[str, ...]) -> str:
    for c in candidates:
        if c in row and row[c] is not None:
            return row[c].strip()
    lower_map = {k.strip().lower(): (v or "").strip() for k, v in row.items()}
    for c in candidates:
        if c.lower() in lower_map:
            return lower_map[c.lower()]
    return ""


def _exclusion_reason(
    row: dict[str, str],
    comp_map: dict[str, ComponentMeta],
) -> str | None:
    des = _pick_col(row, DESIGNATOR_COLS)
    fp = _pick_col(row, FOOTPRINT_COLS).upper()
    comment = _pick_col(row, COMMENT_COLS).upper()
    comp = comp_map.get(des)

    if comp is not None:
        if not comp.add_into_bom or comp.mount_type == "DNP":
            return "DNP / addIntoBom=false (authoritative EDA metadata)"
        if comp.mount_type == "THT":
            return f"THT / post-solder part ({comp.footprint or comp.designator})"
        fp = fp or comp.footprint.upper()
        comment = comment or comp.value.upper()

    if "DNP" in comment or "NO_POP" in comment or "NC_" in comment:
        return "DNP marker in Comment/Value"

    if any(tok in fp or tok in comment for tok in LOW_TEMP_OR_THT_KEYWORDS):
        return f"Low-temp/THT keyword matched ({fp or comment})"

    des_u = des.upper()
    if any(des_u.startswith(p) and len(des_u) > len(p) and des_u[len(p)].isdigit() for p in THT_DESIGNATOR_PREFIXES):
        return f"THT/Pogo/Mounting designator prefix ({des})"

    return None


def filter_cpl_to_smt_only(
    cpl_path: str | Path,
    snapshot: ProjectSnapshot | None = None,
    output_csv: str | Path | None = None,
) -> tuple[SmtFilterResult, GateResult]:
    """Audit raw CPL for THT/DNP contamination and optionally emit `CPL_SMT_ONLY.csv`."""
    src = Path(cpl_path).resolve()
    fieldnames, rows = _read_csv_auto_encoding(src)

    comp_map: dict[str, ComponentMeta] = {}
    if snapshot is not None:
        for c in snapshot.authoritative_components():
            if c.designator:
                comp_map[c.designator] = c

    kept: list[dict[str, str]] = []
    excluded: list[FilteredRow] = []
    findings: list[Finding] = []

    for row in rows:
        des = _pick_col(row, DESIGNATOR_COLS)
        reason = _exclusion_reason(row, comp_map)
        if reason is not None:
            excluded.append(FilteredRow(designator=des, reason=reason, row=row))
            findings.append(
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
        out_path = Path(output_csv).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(kept)
        out_str = str(out_path).replace("\\", "/")

    expected_smd = None
    if snapshot is not None and snapshot.authoritative_components():
        expected_smd = sum(
            1
            for c in snapshot.authoritative_components()
            if c.add_into_bom and c.mount_type == "SMD"
        )

    metrics = {
        "raw_cpl_rows": len(rows),
        "smt_only_rows": len(kept),
        "excluded_non_smt_rows": len(excluded),
        "expected_active_smd_count": expected_smd,
        "output_cpl_path": out_str,
    }
    res = SmtFilterResult(
        raw_count=len(rows),
        smt_only_rows=kept,
        excluded_rows=excluded,
        fieldnames=fieldnames,
        output_path=out_str,
        metrics=metrics,
    )

    # If caller wrote the purified CPL_SMT_ONLY file, report clean PASS on the purified output
    # while preserving excluded rows in metrics; otherwise raw CPL contamination is P0 FAIL.
    if output_csv is not None:
        gate = GateResult(
            gate_id="G4-SMT-CPL",
            title="Pure-SMT CPL Purification Gate",
            status="PASS",
            hard_blocking=True,
            findings=[],
            observations=[
                Finding(
                    rule_id="SMT-02-PURIFIED",
                    severity="INFO",
                    category="smt_cpl",
                    message=(
                        f"Purified CPL written to {out_str}: kept {len(kept)} SMD part(s), "
                        f"excluded {len(excluded)} THT/DNP part(s)."
                    ),
                    location=out_str,
                    evidence={"excluded_designators": [e.designator for e in excluded]},
                )
            ],
            metrics=metrics,
        )
    else:
        gate = GateResult(
            gate_id="G4-SMT-CPL",
            title="Pure-SMT CPL Contamination Audit",
            status="FAIL" if findings else "PASS",
            hard_blocking=True,
            findings=findings,
            metrics=metrics,
        )

    return res, gate
