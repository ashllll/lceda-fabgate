"""Unit tests for WAL transaction-log folding and Gate 1 datasheet verification."""

from __future__ import annotations

import zipfile
from pathlib import Path

from lceda_fabgate.datasheet_gate import inspect_pdf_file, run_datasheet_gate
from lceda_fabgate.wal_parser import fold_wal_stream, load_project

CASE3_DIR = Path(__file__).resolve().parent.parent / "cases" / "case3_defect_injection"


def test_wal_folding_drops_tombstones_and_keeps_latest_ticket() -> None:
    stream = "\n".join(
        [
            '{"type":"DOCHEAD","ticket":1}||{"docType":"PCB","name":"Demo"}|',
            '{"type":"VIA","id":"v1","ticket":1}||{"x":10,"y":20}|',
            '{"type":"VIA","id":"v1","ticket":2}||{"x":30,"y":40}|',
            '{"type":"VIA","id":"v2","ticket":1}||{"x":50,"y":60}|',
            '{"type":"VIA","id":"v2","ticket":2}||null|',
        ]
    )
    doc = fold_wal_stream(stream, source_file="demo.epcb2")
    assert doc.doc_kind == "PCB"
    assert doc.tombstones_dropped == 1
    assert doc.superseded_records == 1
    vias = doc.by_type("VIA")
    assert len(vias) == 1
    assert vias[0].record_id == "v1"
    assert vias[0].payload == {"x": 30, "y": 40}


def test_load_epro2_zip_archive(tmp_path: Path) -> None:
    archive = tmp_path / "sample.epro2"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr(
            "SCH/page1.esch2",
            '{"type":"DOCHEAD","ticket":1}||{"docType":"SCH_PAGE"}|\n'
            '{"type":"COMPONENT","id":"c1","ticket":1}||{"attrs":{"Designator":"R1","Value":"10k","Supplier Part":"C25804"}}|\n',
        )
    snap = load_project(archive)
    assert snap.summary["sch_document_count"] == 1
    assert snap.summary["sch_component_count"] == 1
    assert snap.sch_components[0].designator == "R1"


def test_case3_wal_folding_and_datasheet_magic_gate() -> None:
    snap = load_project(CASE3_DIR / "project")
    # Deleted R999 and via_old must be dropped by WAL tombstone folding
    assert snap.summary["tombstones_dropped"] == 2
    assert snap.summary["via_count"] == 1
    assert all(c.designator != "R999" for c in snap.sch_components)

    # Direct PDF inspection catches 403 WAF HTML masquerading as SGM62112.pdf
    good_pdf = inspect_pdf_file(CASE3_DIR / "datasheets" / "TPS54202DDCR.pdf")
    bad_pdf = inspect_pdf_file(CASE3_DIR / "datasheets" / "SGM62112.pdf")
    assert good_pdf.is_valid_pdf is True
    assert bad_pdf.is_valid_pdf is False
    assert bad_pdf.detected_signature == "HTML_MASQUERADE"

    # Full Gate 1 catches DOC-01 (fake PDF), DOC-02 (U2 missing valid PDF), DOC-03 (PF-02 open),
    # while placing BF-01 into non-blocking observations.
    gate = run_datasheet_gate(
        snap,
        datasheets_dir=CASE3_DIR / "datasheets",
        checklist_path=CASE3_DIR / "fabgate-checklist.json",
    )
    assert gate.status == "FAIL"
    rule_ids = {f.rule_id for f in gate.findings}
    assert {"DOC-01", "DOC-02", "DOC-03"}.issubset(rule_ids)
    assert any(o.rule_id == "DOC-POST-01" for o in gate.observations)
    assert gate.metrics["pdf_valid"] == 1
    assert gate.metrics["pdf_invalid"] == 1
