"""Gate 1: Authoritative EDA metadata & local datasheet magic-byte verification.

Enforces:
1. Streaming `%PDF-<x>.<y>` header check + SHA-256 hash on every local datasheet `.pdf`/`.PDF`
   (catching 403 WAF HTML/JSON/XML masquerading as `.pdf` and 5-byte truncated stubs).
2. Manifest binding (`datasheets-manifest.json`) with exact 64-hex SHA-256 drift detection
   (`DOC-04`), path-aware lookup, fail-closed missing-file handling, and `externalVerifiedOnly`
   deviation coverage (`DOC-EXT-01`).
3. Token-boundary & family-prefix matching with generic part-category stopword filtering
   (never matching generic `"MOSFET"`/`"DIODE"` tokens or non-numeric `-x` words).
4. Expanded key-component coverage (`U/IC/Q/D/MOD/MCU/PMIC/VR/REG/F/L/NTC/RT/TH/SW`)
   plus optional `coverage_mode="all_bom"`.
5. Splits `pre_fab` blocking freeze items vs `post_fab` bench tests; NEVER returns
   `PASS` when `datasheets_dir` is absent or an explicit config path is missing/corrupt.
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

PDF_HEADER_RE = re.compile(rb"^%PDF-\d+\.\d+")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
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
GENERIC_VALUE_TOKEN_RE = re.compile(
    r"^\d+(?:[._rkmunpfv]\d*)?(?:uh|mh|nh|uf|nf|pf|ohm|ohms|khz|mhz|ghz|hz|ma|mv|kv|v|a|w|k|r|m)$",
    re.IGNORECASE,
)
GENERIC_PART_STOPWORDS = {
    "mosfet",
    "nmos",
    "pmos",
    "fet",
    "bjt",
    "npn",
    "pnp",
    "diode",
    "schottky",
    "zener",
    "tvs",
    "esd",
    "resistor",
    "capacitor",
    "inductor",
    "choke",
    "ferrite",
    "bead",
    "fuse",
    "ptc",
    "ntc",
    "thermistor",
    "connector",
    "header",
    "socket",
    "plug",
    "usb",
    "typec",
    "switch",
    "button",
    "encoder",
    "sensor",
    "regulator",
    "ldo",
    "buck",
    "boost",
    "dcdc",
    "module",
    "crystal",
    "oscillator",
    "led",
    "ic",
    "chip",
    "smd",
    "tht",
    "power",
    "datasheet",
}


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
    """Inspect a local PDF file's `%PDF-<ver>` magic header and SHA-256 digest via streaming read."""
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
    is_pdf = bool(PDF_HEADER_RE.match(head)) and size >= 10
    low = head.lstrip().lower()

    if is_pdf:
        sig = head[:8].decode("ascii", errors="replace").strip()
    elif size == 0:
        sig = "EMPTY_FILE"
    elif head.startswith(b"%PDF-"):
        sig = "TRUNCATED_PDF_HEADER"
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


def _is_meaningful_part_token(tok: str) -> bool:
    if len(tok) < 4 or tok in GENERIC_PART_STOPWORDS or GENERIC_VALUE_TOKEN_RE.match(tok):
        return False
    return any(ch.isdigit() for ch in tok)


def _is_within_dir(target: Path, root_dir: Path) -> bool:
    try:
        target.resolve().relative_to(root_dir.resolve())
        return True
    except (ValueError, OSError):
        return False


def _is_key_component(comp: ComponentMeta, coverage_mode: str = "key") -> bool:
    if not comp.add_into_bom or comp.mount_type == "DNP":
        return False
    if coverage_mode == "all_bom":
        return True
    des = comp.designator.strip().upper()
    m = re.match(r"^([A-Z]+)", des)
    prefix = m.group(1) if m else ""
    return prefix in KEY_DESIGNATOR_PREFIXES


GENERIC_MCU_FAMILY_PREFIXES = {
    "esp32",
    "esp8266",
    "stm32",
    "gd32",
    "ch32",
    "nrf52",
    "nrf53",
    "rp2040",
    "atmega",
    "attiny",
    "samd21",
    "lpc17",
    "msp430",
}


def _match_family_pattern(mpn_norm: str, stem_token: str) -> bool:
    """Match family tokens like `sht4x` against `sht40ad1br2`, or `s8261a` against `s8261abrmd`."""
    if (
        not _is_meaningful_part_token(mpn_norm)
        or len(stem_token) < 4
        or stem_token in GENERIC_PART_STOPWORDS
        or stem_token in GENERIC_MCU_FAMILY_PREFIXES
    ):
        return False
    if stem_token.endswith("x") and len(stem_token) >= 4:
        base = stem_token[:-1]
        if any(ch.isdigit() for ch in base) and mpn_norm.startswith(base) and len(mpn_norm) > len(base):
            return True
    if len(stem_token) >= 5 and any(ch.isdigit() for ch in stem_token) and mpn_norm.startswith(stem_token):
        if len(mpn_norm) == len(stem_token) or not mpn_norm[len(stem_token)].isdigit():
            return True
    if len(mpn_norm) >= 6 and stem_token.startswith(mpn_norm):
        if len(stem_token) == len(mpn_norm) or not stem_token[len(mpn_norm)].isdigit():
            return True
    return False


def _matches_pdf_filename(comp: ComponentMeta, pdf_stem: str) -> bool:
    """Token-boundary and family-prefix matcher (filtering generic stopwords)."""
    stem_tokens = [t for t in _tokenize(pdf_stem) if t not in GENERIC_PART_STOPWORDS]
    stem_alnum = _alnum(pdf_stem)

    # 1. Exact LCSC supplier part token match (prevents C7519 matching C75190)
    sp = _alnum(comp.supplier_part)
    if sp and LCSC_CODE_RE.match(sp) and sp in stem_tokens:
        return True

    # 2. Meaningful MPN / Value / DeviceName token & family-prefix match (requires digits, never generic "MOSFET")
    candidates = [comp.manufacturer_part, comp.value, comp.device_name]
    for raw in candidates:
        tok = _alnum(raw)
        if not _is_meaningful_part_token(tok):
            continue
        if tok in stem_tokens or tok == stem_alnum:
            return True
        for st in stem_tokens:
            if _match_family_pattern(tok, st):
                return True
        for seg in pdf_stem.split("_"):
            seg_alnum = _alnum(seg)
            if _match_family_pattern(tok, seg_alnum):
                return True
    return False


def _load_manifest(
    ds_path: Path | None,
    manifest_path: str | Path | None = None,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], list[Deviation], set[str], list[Finding]]:
    """Load optional `datasheets-manifest.json` mapping normalized MPNs/LCSCs to entries."""
    findings: list[Finding] = []
    mpath: Path | None = None
    if manifest_path:
        mpath = Path(manifest_path).resolve()
        if not mpath.is_file():
            findings.append(
                Finding(
                    rule_id="DOC-04",
                    severity="P0",
                    category="datasheet_manifest",
                    message=f"Specified datasheet manifest file does not exist: {mpath}",
                    location=str(mpath).replace("\\", "/"),
                )
            )
            return {}, [], [], set(), findings
    elif ds_path is not None:
        for candidate in (
            ds_path / "datasheets-manifest.json",
            ds_path.parent / "datasheets-manifest.json",
        ):
            if candidate.is_file():
                mpath = candidate
                break

    if mpath is None or not mpath.is_file():
        return {}, [], [], set(), findings

    try:
        raw = json.loads(mpath.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        findings.append(
            Finding(
                rule_id="DOC-04",
                severity="P0",
                category="datasheet_manifest",
                message=f"Failed to parse datasheet manifest JSON '{mpath.name}': {exc}",
                location=str(mpath).replace("\\", "/"),
            )
        )
        return {}, [], [], set(), findings

    entries: list[dict[str, Any]] = []
    if isinstance(raw, dict):
        has_known_key = any(k in raw for k in ("datasheets", "files", "externalVerifiedOnly"))
        if not has_known_key:
            findings.append(
                Finding(
                    rule_id="DOC-04",
                    severity="P0",
                    category="datasheet_manifest",
                    message=f"Manifest JSON '{mpath.name}' missing required 'datasheets' or 'files' array.",
                    location=str(mpath).replace("\\", "/"),
                )
            )
            return {}, [], [], set(), findings
        raw_entries = raw.get("datasheets") if "datasheets" in raw else raw.get("files", [])
        if not isinstance(raw_entries, list):
            findings.append(
                Finding(
                    rule_id="DOC-04",
                    severity="P0",
                    category="datasheet_manifest",
                    message=f"Manifest '{mpath.name}' 'datasheets'/'files' field must be a JSON list.",
                    location=str(mpath).replace("\\", "/"),
                )
            )
            raw_entries = []
        raw_ext = raw.get("externalVerifiedOnly", [])
        if raw_ext is not None and not isinstance(raw_ext, list):
            findings.append(
                Finding(
                    rule_id="DOC-04",
                    severity="P0",
                    category="datasheet_manifest",
                    message=f"Manifest '{mpath.name}' 'externalVerifiedOnly' field must be a JSON list.",
                    location=str(mpath).replace("\\", "/"),
                )
            )
            raw_ext = []
    elif isinstance(raw, list):
        raw_entries = raw
        raw_ext = []
    else:
        findings.append(
            Finding(
                rule_id="DOC-04",
                severity="P0",
                category="datasheet_manifest",
                message=f"Manifest '{mpath.name}' root must be a JSON object or list, got {type(raw).__name__}.",
                location=str(mpath).replace("\\", "/"),
            )
        )
        return {}, [], [], set(), findings

    mpn_map: dict[str, dict[str, Any]] = {}
    deviations: list[Deviation] = []
    ext_verified_norms: set[str] = set()
    for idx, entry in enumerate(raw_entries):
        if not isinstance(entry, dict):
            findings.append(
                Finding(
                    rule_id="DOC-04",
                    severity="P0",
                    category="datasheet_manifest",
                    message=f"Manifest '{mpath.name}' entry [{idx}] must be a JSON object.",
                    location=str(mpath).replace("\\", "/"),
                )
            )
            continue
        rel_p = str(entry.get("path") or entry.get("filename") or "").strip()
        if not rel_p:
            findings.append(
                Finding(
                    rule_id="DOC-04",
                    severity="P0",
                    category="datasheet_manifest",
                    message=f"Manifest '{mpath.name}' entry [{idx}] missing 'path' or 'filename'.",
                    location=str(mpath).replace("\\", "/"),
                )
            )
            continue
        sha_val = str(entry.get("sha256") or "").strip().lower()
        if not sha_val:
            findings.append(
                Finding(
                    rule_id="DOC-04",
                    severity="P0",
                    category="datasheet_manifest",
                    message=f"Manifest '{mpath.name}' entry '{rel_p}' missing required 64-hex 'sha256'.",
                    location=str(mpath).replace("\\", "/"),
                )
            )
        entries.append(entry)
        for key_field in ("mpns", "supplier_parts", "parts"):
            raw_list = entry.get(key_field)
            if raw_list is None:
                continue
            if not isinstance(raw_list, list):
                findings.append(
                    Finding(
                        rule_id="DOC-04",
                        severity="P0",
                        category="datasheet_manifest",
                        message=f"Manifest '{mpath.name}' field '{key_field}' on '{rel_p}' must be a list.",
                        location=str(mpath).replace("\\", "/"),
                    )
                )
                continue
            for item in raw_list:
                norm = _alnum(str(item))
                if norm and not GENERIC_VALUE_TOKEN_RE.match(norm):
                    mpn_map[norm] = entry
        for single_field in ("mpn", "supplier_part"):
            if entry.get(single_field):
                snorm = _alnum(str(entry[single_field]))
                if snorm and not GENERIC_VALUE_TOKEN_RE.match(snorm):
                    mpn_map[snorm] = entry

    for idx_e, item in enumerate(raw_ext or []):
        if not isinstance(item, dict):
            findings.append(
                Finding(
                    rule_id="DOC-04",
                    severity="P0",
                    category="datasheet_manifest",
                    message=f"Manifest '{mpath.name}' externalVerifiedOnly[{idx_e}] must be a JSON object.",
                    location=str(mpath).replace("\\", "/"),
                )
            )
            continue
        part_id = str(item.get("mpn") or item.get("part") or item.get("supplier_part") or "").strip()
        reason = str(item.get("reason") or "").strip()
        if not part_id or not reason:
            findings.append(
                Finding(
                    rule_id="DOC-04",
                    severity="P0",
                    category="datasheet_manifest",
                    message=f"Manifest '{mpath.name}' externalVerifiedOnly[{idx_e}] requires non-empty part and reason.",
                    location=str(mpath).replace("\\", "/"),
                )
            )
            continue
        ext_verified_norms.add(_alnum(part_id))
        for k in ("mpn", "part", "supplier_part"):
            if item.get(k):
                ext_verified_norms.add(_alnum(str(item[k])))
        deviations.append(
            Deviation(
                rule_id="DOC-EXT-01",
                location=str(mpath).replace("\\", "/"),
                net=None,
                measured_geometry=part_id,
                reason_unfixable=reason,
                retest_condition="Archive local %PDF- copy if redistributed",
            )
        )
    return mpn_map, entries, deviations, ext_verified_norms, findings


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

    for inv_err in snapshot.input_validation_errors():
        findings.append(
            Finding(
                rule_id="DOC-00-INVALID-PROJECT",
                severity="P0",
                category="invalid_project_input",
                message=inv_err,
                location=snapshot.root_path,
            )
        )

    ds_path = Path(datasheets_dir).resolve() if datasheets_dir else None
    has_ds_dir = bool(ds_path and ds_path.is_dir())
    if datasheets_dir and not has_ds_dir:
        findings.append(
            Finding(
                rule_id="DOC-00-MISSING-DIR",
                severity="P0",
                category="datasheet_input",
                message=f"Specified datasheet directory does not exist or is not a directory: {ds_path}",
                location=str(ds_path).replace("\\", "/") if ds_path else None,
            )
        )
    manifest_mpn_map: dict[str, dict[str, Any]] = {}
    ext_verified_norms: set[str] = set()

    if manifest_path and not has_ds_dir:
        mp = Path(manifest_path).resolve()
        manifest_mpn_map, manifest_entries, m_devs, ext_verified_norms, m_findings = _load_manifest(None, mp)
        deviations.extend(m_devs)
        findings.extend(m_findings)
        # Validate manifest-declared PDF existence & SHA-256 relative to manifest_path.parent even without datasheets_dir
        base_dir = mp.parent
        for entry in manifest_entries:
            if not isinstance(entry, dict):
                continue
            rel_path = str(entry.get("path") or entry.get("filename") or "").strip()
            expected_sha = str(entry.get("sha256") or "").strip().lower()
            if not rel_path:
                continue
            rel_p = Path(rel_path)
            if rel_p.is_absolute() or ".." in rel_p.parts or not _is_within_dir(base_dir / rel_p, base_dir):
                findings.append(
                    Finding(
                        rule_id="DOC-04",
                        severity="P0",
                        category="datasheet_manifest",
                        message=f"Manifest datasheet path '{rel_path}' escapes allowed directory '{base_dir}'.",
                        location=str(mp).replace("\\", "/"),
                    )
                )
                continue
            target_file = base_dir / rel_p
            if not target_file.is_file():
                findings.append(
                    Finding(
                        rule_id="DOC-04",
                        severity="P0",
                        category="datasheet_manifest",
                        message=f"Manifest-declared datasheet file '{rel_path}' is missing relative to '{base_dir}'.",
                        location=str(target_file).replace("\\", "/"),
                    )
                )
                continue
            rec = inspect_pdf_file(target_file)
            pdf_records.append(rec)
            if not rec.is_valid_pdf:
                findings.append(
                    Finding(
                        rule_id="DOC-01",
                        severity="P0",
                        category="datasheet",
                        message=f"Invalid manifest-referenced PDF '{rec.filename}': detected {rec.detected_signature} ({rec.size_bytes} bytes)",
                        location=rec.path,
                    )
                )
            elif expected_sha and (len(expected_sha) != 64 or not all(ch in "0123456789abcdef" for ch in expected_sha)):
                findings.append(
                    Finding(
                        rule_id="DOC-04",
                        severity="P0",
                        category="datasheet_manifest",
                        message=f"Manifest SHA-256 for '{rec.filename}' is not a valid 64-hex digest: {expected_sha!r}",
                        location=rec.path,
                    )
                )
            elif expected_sha and rec.sha256.lower() != expected_sha:
                findings.append(
                    Finding(
                        rule_id="DOC-04",
                        severity="P0",
                        category="datasheet_manifest",
                        message=f"Datasheet '{rec.filename}' SHA-256 drift detected (expected {expected_sha[:12]}…, got {rec.sha256[:12]}…).",
                        location=rec.path,
                    )
                )

    if has_ds_dir and ds_path is not None:
        manifest_mpn_map, manifest_entries, deviations, ext_verified_norms, m_findings = _load_manifest(
            ds_path, manifest_path
        )
        findings.extend(m_findings)

        # Case-insensitive discovery for .pdf / .PDF across Linux/macOS/Windows
        pdf_files = sorted(
            p for p in ds_path.rglob("*") if p.is_file() and p.suffix.lower() == ".pdf"
        )
        rec_by_rel: dict[str, PdfAuditRecord] = {}
        recs_by_basename: dict[str, list[PdfAuditRecord]] = {}

        for pdf in pdf_files:
            if not _is_within_dir(pdf, ds_path):
                findings.append(
                    Finding(
                        rule_id="DOC-01",
                        severity="P0",
                        category="datasheet",
                        message=f"Datasheet link '{pdf.name}' resolves outside datasheets directory '{ds_path}'.",
                        location=str(pdf).replace("\\", "/"),
                    )
                )
                continue
            rec = inspect_pdf_file(pdf)
            pdf_records.append(rec)
            rel_key = str(pdf.resolve().relative_to(ds_path.resolve())).replace("\\", "/").lower()
            rec_by_rel[rel_key] = rec
            recs_by_basename.setdefault(rec.filename.lower(), []).append(rec)
            if not rec.is_valid_pdf:
                findings.append(
                    Finding(
                        rule_id="DOC-01",
                        severity="P0",
                        category="datasheet",
                        message=(
                            f"Invalid PDF file '{rec.filename}': missing valid '%PDF-<ver>' header "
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

        # Verify manifest-declared exact 64-hex SHA-256 & existence (DOC-04)
        reported_doc01_paths = {f.location for f in findings if f.rule_id == "DOC-01"}
        for entry in manifest_entries:
            if not isinstance(entry, dict):
                continue
            rel_path = str(entry.get("path") or entry.get("filename") or "").strip()
            expected_sha = str(entry.get("sha256") or "").strip().lower()
            if not rel_path:
                continue
            rel_p = Path(rel_path)
            if rel_p.is_absolute() or ".." in rel_p.parts or not _is_within_dir(ds_path / rel_p, ds_path):
                findings.append(
                    Finding(
                        rule_id="DOC-04",
                        severity="P0",
                        category="datasheet_manifest",
                        message=f"Manifest datasheet path '{rel_path}' escapes datasheets directory '{ds_path}'.",
                        location=str(ds_path).replace("\\", "/"),
                    )
                )
                continue
            norm_rel = "/".join(part for part in rel_path.replace("\\", "/").split("/") if part and part != ".").lower()
            target_file = ds_path / rel_p

            rec = rec_by_rel.get(norm_rel)
            if rec is None and "/" not in norm_rel:
                cands = recs_by_basename.get(norm_rel, [])
                if len(cands) == 1:
                    rec = cands[0]
            if rec is None and target_file.is_file():
                rec = inspect_pdf_file(target_file)
                pdf_records.append(rec)
                if not rec.is_valid_pdf and rec.path not in reported_doc01_paths:
                    reported_doc01_paths.add(rec.path)
                    findings.append(
                        Finding(
                            rule_id="DOC-01",
                            severity="P0",
                            category="datasheet",
                            message=(
                                f"Invalid manifest-referenced PDF '{rec.filename}': "
                                f"detected {rec.detected_signature} ({rec.size_bytes} bytes)"
                            ),
                            location=rec.path,
                        )
                    )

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
            elif expected_sha:
                if not SHA256_HEX_RE.match(expected_sha) or rec.sha256.lower() != expected_sha:
                    findings.append(
                        Finding(
                            rule_id="DOC-04",
                            severity="P0",
                            category="datasheet_manifest",
                            message=(
                                f"Datasheet SHA-256 mismatch or invalid digest length for '{rec.filename}': "
                                f"expected {expected_sha[:16]}... (len={len(expected_sha)}), got {rec.sha256[:16]}..."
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
    valid_rel_or_names: set[str] = set()
    for r in valid_pdfs:
        valid_rel_or_names.add(r.filename.lower())
        if has_ds_dir and ds_path is not None:
            try:
                rel_s = str(Path(r.path).resolve().relative_to(ds_path)).replace("\\", "/").lower()
                valid_rel_or_names.add(rel_s)
            except ValueError:
                pass

    active_key_parts = [
        c for c in snapshot.authoritative_components() if _is_key_component(c, coverage_mode=coverage_mode)
    ]
    missing_key_parts: list[str] = []
    if has_ds_dir or bool(manifest_path):
        manifest_base = ds_path if (has_ds_dir and ds_path is not None) else (Path(manifest_path).resolve().parent if manifest_path else None)
        if manifest_base is not None:
            for r in valid_pdfs:
                try:
                    rel_m = str(Path(r.path).resolve().relative_to(manifest_base.resolve())).replace("\\", "/").lower()
                    valid_rel_or_names.add(rel_m)
                except ValueError:
                    pass
        for comp in active_key_parts:
            matched = False
            for cand in (comp.manufacturer_part, comp.supplier_part, comp.value):
                norm = _alnum(cand)
                if not norm or GENERIC_VALUE_TOKEN_RE.match(norm):
                    continue
                if norm in ext_verified_norms:
                    matched = True
                    break
                if norm in manifest_mpn_map:
                    entry = manifest_mpn_map[norm]
                    raw_ref = "/".join(
                        part
                        for part in str(entry.get("path") or entry.get("filename") or "").replace("\\", "/").split("/")
                        if part and part != "."
                    ).lower()
                    if "/" in raw_ref:
                        if raw_ref in valid_rel_or_names:
                            matched = True
                            break
                    else:
                        fname = Path(raw_ref).name.lower()
                        if (raw_ref and raw_ref in valid_rel_or_names) or (fname and fname in valid_rel_or_names):
                            matched = True
                            break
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

    pre_fab_unresolved = 0
    post_fab_pending = 0
    if checklist_path:
        cp = Path(checklist_path).resolve()
        if cp.is_file():
            try:
                raw_cl = json.loads(cp.read_text(encoding="utf-8"))
                if not isinstance(raw_cl, dict):
                    raise ValueError(f"Expected JSON object at root, got {type(raw_cl).__name__}")
                if "pre_fab" not in raw_cl and "post_fab" not in raw_cl:
                    raise ValueError("Checklist JSON object must contain 'pre_fab' and/or 'post_fab' arrays")
                if "pre_fab" in raw_cl and raw_cl["pre_fab"] is not None and not isinstance(raw_cl["pre_fab"], list):
                    raise ValueError("'pre_fab' must be a JSON list")
                if "post_fab" in raw_cl and raw_cl["post_fab"] is not None and not isinstance(raw_cl["post_fab"], list):
                    raise ValueError("'post_fab' must be a JSON list")
                data = raw_cl
            except Exception as exc:  # noqa: BLE001
                findings.append(
                    Finding(
                        rule_id="DOC-03",
                        severity="P0",
                        category="pre_fab_freeze",
                        message=f"Failed to parse checklist JSON '{cp.name}': {exc}",
                        location=str(cp).replace("\\", "/"),
                    )
                )
                data = {}
            for idx_pf, item in enumerate((data.get("pre_fab") or []) if isinstance(data, dict) else []):
                if not isinstance(item, dict):
                    pre_fab_unresolved += 1
                    findings.append(
                        Finding(
                            rule_id="DOC-03",
                            severity="P0",
                            category="pre_fab_freeze",
                            message=f"Invalid non-object entry pre_fab[{idx_pf}] in '{cp.name}'.",
                            location=str(cp).replace("\\", "/"),
                        )
                    )
                    continue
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
            for idx_post, item in enumerate((data.get("post_fab") or []) if isinstance(data, dict) else []):
                if not isinstance(item, dict):
                    findings.append(
                        Finding(
                            rule_id="DOC-03",
                            severity="P0",
                            category="pre_fab_freeze",
                            message=f"Invalid non-object entry post_fab[{idx_post}] in '{cp.name}'.",
                            location=str(cp).replace("\\", "/"),
                        )
                    )
                    continue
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
            findings.append(
                Finding(
                    rule_id="DOC-03",
                    severity="P0",
                    category="pre_fab_freeze",
                    message=f"Specified checklist file does not exist: {cp}",
                    location=str(cp).replace("\\", "/"),
                )
            )

    has_p0 = any(f.severity == "P0" for f in findings)
    if has_p0:
        gate_status = "FAIL"
    elif not has_ds_dir and not manifest_path:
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
