"""Gate 1: Authoritative EDA metadata & local datasheet magic-byte verification.

Enforces:
1. Streaming `%PDF-` magic-byte check + SHA-256 hash on every local datasheet `.pdf`
   (catching 403 WAF HTML/JSON/XML masquerading as `.pdf` without loading large PDFs into RAM).
2. Manifest binding (`datasheets-manifest.json` or `index.md`) with SHA-256 drift detection
   (`DOC-04`) and transparent `externalVerifiedOnly` deviation disclosure.
3. Token-boundary & family-prefix matching (eliminating substring false positives like
   `C7519` -> `C75190` and false negatives like `S-8261ABRMD` -> `S-8261A_ABLIC.pdf`).
4. Expanded key-component coverage (`U/IC/Q/D/MOD/MCU/PMIC/VR/REG/F/L/NTC/RT/TH/SW`)
   plus optional `coverage_mode="all_bom"`.
5. Splits `pre_fab` blocking freeze items vs `post_fab` bench tests; NEVER returns
   `PASS` when `datasheets_dir` is absent.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import Deviation, Finding, GateResult
from .wal_parser import ComponentMeta, ProjectSnapshot

PDF_MAGIC = b"%PDF-"
KEY_DESIGNATOR_PREFIXES = (
    "U",
    "IC",
    "Q",
    "D",
    "MOD",
    "MCU",
    "PMIC",
    "VR",
    "REG",
    "F",
    "L",
    "NTC",
    "RT",
    "TH",
    "SW",
)
LCSC_CODE_RE = re.compile(r"^c\d{4,}$")


@dataclass
class PdfAuditRecord:
    """Validation result of a single local PDF file."""

    filename: str
    path: str
    size_bytes: int
    sha256: str
    is_valid_pdf: bool
    detected_signature: str


def inspect_pdf_file(path: Path) -> PdfAuditRecord:
    """Inspect a local PDF file's `%PDF-` magic header and SHA-256 digest via streaming read."""
    h = hashlib.sha256()
    size = 0
    head = b""
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            if not head:
                head = chunk[:64]
            size += len(chunk)
            h.update(chunk)

    sha = h.hexdigest()
    is_pdf = head.startswith(PDF_MAGIC)
    low = head.lstrip().lower()

    if is_pdf:
        sig = head[:8].decode("ascii", errors="replace").strip()
    elif size == 0:
        sig = "EMPTY_FILE"
    elif low.startswith((b"<html", b"<!doctype", b"<?xml", b"<body")):
        sig = "HTML_MASQUERADE"
    elif low.startswith((b"{", b"[")):
        sig = "JSON_MASQUERADE"
    else:
        sig = head[:16].hex()

    return PdfAuditRecord(
        filename=path.name,
        path=str(path).replace("\\", "/"),
        size_bytes=size,
        sha256=sha,
        is_valid_pdf=is_pdf,
        detected_signature=sig,
    )


def _tokenize(s: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", s.lower()) if t]


def _alnum(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", s.lower())


def _is_key_component(comp: ComponentMeta, coverage_mode: str = "key") -> bool:
    if not comp.add_into_bom or comp.mount_type == "DNP":
        return False
    if coverage_mode == "all_bom":
        return True
    des = comp.designator.strip().upper()
    m = re.match(r"^([A-Z]+)", des)
    prefix = m.group(1) if m else ""
    return prefix in KEY_DESIGNATOR_PREFIXES


def _match_family_pattern(mpn_norm: str, stem_token: str) -> bool:
    """Match family tokens like `sht4x` against `sht40ad1br2`, or `s8261a` against `s8261abrmd`."""
    if not mpn_norm or len(stem_token) < 4:
        return False
    if stem_token.endswith("x") and len(stem_token) >= 4:
        base = stem_token[:-1]
        if mpn_norm.startswith(base) and len(mpn_norm) > len(base):
            return True
    # Prefix match for family datasheets (e.g. `tmp102` matches `tmp102aidrlr`, `tpd2e2u06` matches `tpd2e2u06qdbzrq1`)
    if len(stem_token) >= 5 and mpn_norm.startswith(stem_token):
        return True
    if len(mpn_norm) >= 6 and stem_token.startswith(mpn_norm):
        return True
    return False


def _matches_pdf_filename(comp: ComponentMeta, pdf_stem: str) -> bool:
    """Token-boundary and family-prefix matcher (never blind unanchored substrings)."""
    stem_tokens = _tokenize(pdf_stem)
    stem_alnum = _alnum(pdf_stem)

    # 1. Exact LCSC supplier part token match (prevents C7519 matching C75190)
    sp = _alnum(comp.supplier_part)
    if sp and LCSC_CODE_RE.match(sp) and sp in stem_tokens:
        return True

    # 2. MPN / Value / DeviceName token & family-prefix match (excludes Designator!)
    candidates = [comp.manufacturer_part, comp.value, comp.device_name]
    for raw in candidates:
        tok = _alnum(raw)
        if len(tok) < 4:
            continue
        if tok in stem_tokens or tok == stem_alnum:
            return True
        if len(tok) >= 6 and tok in stem_alnum:
            return True
        # Check prefix against combined leading tokens of filename (e.g. `S-8261A_ABLIC` -> `s8261a`)
        for st in stem_tokens:
            if _match_family_pattern(tok, st):
                return True
        # Also test hyphen-collapsed leading segment before first `_` (e.g. `S-8261A` in `S-8261A_ABLIC`)
        for seg in pdf_stem.split("_"):
            seg_alnum = _alnum(seg)
            if _match_family_pattern(tok, seg_alnum):
                return True
    return False


def _load_manifest(
    ds_path: Path,
    manifest_path: str | Path | None = None,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], list[Deviation]]:
    """Load optional `datasheets-manifest.json` mapping normalized MPNs/LCSCs to entries."""
    mpath: Path | None = Path(manifest_path).resolve() if manifest_path else None
    if mpath is None:
        for candidate in (
            ds_path / "datasheets-manifest.json",
            ds_path.parent / "datasheets-manifest.json",
        ):
            if candidate.is_file():
                mpath = candidate
                break

    if mpath is None or not mpath.is_file():
        return {}, [], []

    raw = json.loads(mpath.read_text(encoding="utf-8"))
    entries = raw.get("datasheets", raw.get("files", raw)) if isinstance(raw, dict) else raw
    if not isinstance(entries, list):
        entries = []

    mpn_map: dict[str, dict[str, Any]] = {}
    deviations: list[Deviation] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for key_field in ("mpns", "supplier_parts", "parts"):
            for item in entry.get(key_field, []) or []:
                norm = _alnum(str(item))
                if norm:
                    mpn_map[norm] = entry
        for single_field in ("mpn", "supplier_part"):
            if entry.get(single_field):
                mpn_map[_alnum(str(entry[single_field]))] = entry

    ext_only = raw.get("externalVerifiedOnly", []) if isinstance(raw, dict) else []
    for item in ext_only or []:
        if isinstance(item, dict):
            deviations.append(
                Deviation(
                    rule_id="DOC-EXT-01",
                    location=str(mpath).replace("\\", "/"),
                    net=None,
                    measured_geometry=str(item.get("mpn") or item.get("part") or "external"),
                    reason_unfixable=str(item.get("reason") or "External-only verified datasheet"),
                    retest_condition="Archive local %PDF- copy if redistributed",
                )
            )
    return mpn_map, entries, deviations


def run_datasheet_gate(
    snapshot: ProjectSnapshot,
    datasheets_dir: str | Path | None = None,
    checklist_path: str | Path | None = None,
    manifest_path: str | Path | None = None,
    coverage_mode: str = "key",
) -> GateResult:
    """Run Gate 1 (datasheet magic-byte validation, manifest SHA-256, and pre_fab/post_fab freeze)."""
    findings: list[Finding] = []
    observations: list[Finding] = []
    deviations: list[Deviation] = []
    pdf_records: list[PdfAuditRecord] = []

    ds_path = Path(datasheets_dir).resolve() if datasheets_dir else None
    has_ds_dir = bool(ds_path and ds_path.is_dir())
    manifest_mpn_map: dict[str, dict[str, Any]] = {}

    if has_ds_dir and ds_path is not None:
        manifest_mpn_map, manifest_entries, deviations = _load_manifest(ds_path, manifest_path)
        for pdf in sorted(ds_path.rglob("*.pdf")):
            rec = inspect_pdf_file(pdf)
            pdf_records.append(rec)
            if not rec.is_valid_pdf:
                findings.append(
                    Finding(
                        rule_id="DOC-01",
                        severity="P0",
                        category="datasheet",
                        message=(
                            f"Invalid PDF file '{rec.filename}': missing '%PDF-' magic header "
                            f"(detected {rec.detected_signature}, {rec.size_bytes} bytes)"
                        ),
                        location=rec.path,
                        evidence={
                            "sha256": rec.sha256,
                            "size_bytes": rec.size_bytes,
                            "detected_signature": rec.detected_signature,
                        },
                    )
                )

        # Verify manifest-declared SHA-256 & existence (DOC-04)
        rec_by_name = {r.filename.lower(): r for r in pdf_records}
        for entry in manifest_entries:
            rel_path = str(entry.get("path") or entry.get("filename") or "").strip()
            expected_sha = str(entry.get("sha256") or "").strip().lower()
            if not rel_path:
                continue
            target_file = (ds_path / rel_path) if not Path(rel_path).is_absolute() else Path(rel_path)
            rec = rec_by_name.get(Path(rel_path).name.lower())
            if rec is None and target_file.is_file():
                rec = inspect_pdf_file(target_file)
                pdf_records.append(rec)
            if rec is None:
                findings.append(
                    Finding(
                        rule_id="DOC-04",
                        severity="P0",
                        category="datasheet_manifest",
                        message=f"Manifest-declared datasheet missing on disk: '{rel_path}'.",
                        location=str(target_file).replace("\\", "/"),
                    )
                )
            elif expected_sha and not rec.sha256.lower().startswith(expected_sha):
                findings.append(
                    Finding(
                        rule_id="DOC-04",
                        severity="P0",
                        category="datasheet_manifest",
                        message=(
                            f"Datasheet SHA-256 mismatch for '{rec.filename}': expected "
                            f"{expected_sha[:16]}..., got {rec.sha256[:16]}..."
                        ),
                        location=rec.path,
                        evidence={"expected_sha256": expected_sha, "actual_sha256": rec.sha256},
                    )
                )
    else:
        observations.append(
            Finding(
                rule_id="DOC-OBS-01",
                severity="P1",
                category="datasheet",
                message="No local datasheets directory provided or directory does not exist; PDF magic verification skipped.",
                location=str(ds_path) if ds_path else None,
            )
        )

    valid_pdfs = [r for r in pdf_records if r.is_valid_pdf]
    valid_stems = [Path(r.filename).stem for r in valid_pdfs]
    valid_names_lower = {r.filename.lower() for r in valid_pdfs}

    active_key_parts = [
        c for c in snapshot.authoritative_components() if _is_key_component(c, coverage_mode=coverage_mode)
    ]
    missing_key_parts: list[str] = []
    if has_ds_dir:
        for comp in active_key_parts:
            matched = False
            # 1. Check manifest mapping first
            for cand in (comp.manufacturer_part, comp.supplier_part, comp.value):
                norm = _alnum(cand)
                if norm and norm in manifest_mpn_map:
                    entry = manifest_mpn_map[norm]
                    fname = Path(str(entry.get("path") or entry.get("filename") or "")).name.lower()
                    if fname in valid_names_lower:
                        matched = True
                        break
            # 2. Fall back to strict token-boundary / family-prefix filename matching
            if not matched:
                matched = any(_matches_pdf_filename(comp, stem) for stem in valid_stems)

            if not matched:
                missing_key_parts.append(comp.designator or comp.manufacturer_part or comp.record_id)
                findings.append(
                    Finding(
                        rule_id="DOC-02",
                        severity="P0",
                        category="datasheet",
                        message=(
                            f"Active key component {comp.designator or comp.record_id} "
                            f"({comp.manufacturer_part or comp.value or comp.supplier_part or 'unknown MPN'}) "
                            "has no verified local %PDF- datasheet."
                        ),
                        location=comp.source_file,
                        designator=comp.designator or None,
                        evidence={
                            "supplier_part": comp.supplier_part,
                            "manufacturer_part": comp.manufacturer_part,
                            "value": comp.value,
                        },
                    )
                )

    # Load optional pre_fab / post_fab freeze checklist
    pre_fab_unresolved = 0
    post_fab_pending = 0
    if checklist_path:
        cp = Path(checklist_path).resolve()
        if cp.is_file():
            data: dict[str, Any] = json.loads(cp.read_text(encoding="utf-8"))
            for item in data.get("pre_fab", []):
                status = str(item.get("status", "OPEN")).upper()
                if status not in {"PASS", "CLOSED", "VERIFIED", "DONE"}:
                    pre_fab_unresolved += 1
                    findings.append(
                        Finding(
                            rule_id="DOC-03",
                            severity="P0",
                            category="pre_fab_freeze",
                            message=(
                                f"Unresolved pre_fab freeze item [{item.get('id', '?')}]: "
                                f"{item.get('title') or item.get('description', '')}"
                            ),
                            location=str(cp).replace("\\", "/"),
                            evidence=item,
                        )
                    )
            for item in data.get("post_fab", []):
                status = str(item.get("status", "PENDING")).upper()
                if status not in {"PASS", "CLOSED", "VERIFIED", "DONE"}:
                    post_fab_pending += 1
                    observations.append(
                        Finding(
                            rule_id="DOC-POST-01",
                            severity="INFO",
                            category="post_fab_bench",
                            message=(
                                f"Deferred post_fab bench test [{item.get('id', '?')}]: "
                                f"{item.get('title') or item.get('description', '')}"
                            ),
                            location=str(cp).replace("\\", "/"),
                            evidence=item,
                        )
                    )
        else:
            observations.append(
                Finding(
                    rule_id="DOC-OBS-02",
                    severity="P1",
                    category="pre_fab_freeze",
                    message=f"Specified checklist file does not exist: {cp}",
                    location=str(cp).replace("\\", "/"),
                )
            )

    has_p0 = any(f.severity == "P0" for f in findings)
    # Zero-trust rule: never return PASS when datasheets directory was not verified!
    if has_p0:
        gate_status = "FAIL"
    elif not has_ds_dir:
        gate_status = "WARN"
    else:
        gate_status = "PASS"

    return GateResult(
        gate_id="G1-DATASHEET",
        title="Authoritative Source & Datasheet Magic Gate",
        status=gate_status,
        hard_blocking=True,
        findings=findings,
        observations=observations,
        deviations=deviations,
        metrics={
            "pdf_total": len(pdf_records),
            "pdf_valid": len(valid_pdfs),
            "pdf_invalid": len(pdf_records) - len(valid_pdfs),
            "active_key_components": len(active_key_parts),
            "missing_key_datasheets": len(missing_key_parts),
            "pre_fab_unresolved": pre_fab_unresolved,
            "post_fab_pending": post_fab_pending,
            "verified_pdfs": [
                {
                    "filename": r.filename,
                    "sha256": r.sha256,
                    "size_bytes": r.size_bytes,
                }
                for r in valid_pdfs
            ],
        },
    )
