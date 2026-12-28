"""Wave 1 + Wave 2 regression tests: real 4.1.140 WAL, zero-trust verdict, Stage 3 & multi-vendor LLM."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from lceda_fabgate import __version__
from lceda_fabgate.benchmark import (
    BenchmarkCaseSpec,
    aggregate_vendor_matrix,
    run_vendor_benchmark,
    write_vendor_evidence,
)
from lceda_fabgate.cam_dfm_gate import run_cam_dfm_gate
from lceda_fabgate.cli_runner import EdaCliRunner
from lceda_fabgate.datasheet_gate import _matches_pdf_filename, run_datasheet_gate
from lceda_fabgate.elec_mech_gate import (
    ZAxisStackupSpec,
    evaluate_z_axis_stackup,
    run_elec_mech_gate,
)
from lceda_fabgate.llm_reviewer import LlmConfig, run_llm_stage3_review
from lceda_fabgate.models import FabGateReport, GateResult
from lceda_fabgate.safe_autofix import apply_safe_autofix
from lceda_fabgate.wal_parser import ComponentMeta, fold_wal_stream, load_project, pad_has_real_hole

CASE3_DIR = Path(__file__).resolve().parent.parent / "cases" / "case3_defect_injection"


def test_real_41140_empty_tombstone_and_multi_dochead_isolation(tmp_path: Path) -> None:
    # Mimics authentic EasyEDA Pro 4.1.140 multi-DOCHEAD .esch2 + .epcb2 with `|||` tombstones
    sch_text = "\n".join(
        [
            '{"type":"DOCHEAD","ticket":10}||{"docType":"SYMBOL","uuid":"sym_real"}|',
            '{"type":"META","ticket":11,"id":"META"}||{"title":"C0402","docType":2}|',
            '{"type":"ATTR","ticket":12,"id":"e1"}||{"parentId":"","key":"Pin Name","value":"1","valueVisible":false,"x":0,"y":0}|',
            '{"type":"DOCHEAD","ticket":20}||{"docType":"SYMBOL","uuid":"sym_gnd"}|',
            '{"type":"META","ticket":21,"id":"META"}||{"title":"GND","docType":18}|',
            '{"type":"DOCHEAD","ticket":30}||{"docType":"SCH_PAGE","uuid":"page_1"}|',
            '{"type":"COMPONENT","ticket":31,"id":"comp_c6"}||{"x":100,"y":100,"attrs":{"Symbol":"sym_real","Designator":"C6","Value":"100nF","Supplier Part":"C1525"}}|',
            '{"type":"COMPONENT","ticket":32,"id":"comp_gnd"}||{"x":200,"y":200,"attrs":{"Symbol":"sym_gnd","Global Net Name":"GND"}}|',
            '{"type":"COMPONENT","ticket":33,"id":"comp_dead"}||{"x":300,"y":300,"attrs":{"Symbol":"sym_real","Designator":"R99"}}|',
            '{"type":"COMPONENT","ticket":999,"id":"comp_dead"}|||',
        ]
    )
    pcb_text = "\n".join(
        [
            '{"type":"DOCHEAD","ticket":10}||{"docType":"FOOTPRINT","uuid":"fp_c0402"}|',
            '{"type":"META","ticket":11,"id":"META"}||{"title":"C0402"}|',
            # Real LCSC zero-width hole dict on SMD capacitor!
            '{"type":"PAD","ticket":12,"id":"e7"}||{"layerId":1,"num":"1","centerX":-20,"centerY":0,"hole":{"holeType":"ROUND","width":0,"height":0},"defaultPad":{"padType":"RECT","width":24,"height":24},"topPasteExpansion":0}|',
            '{"type":"LAYER_PHYS","ticket":13,"id":"[\\"LAYER_PHYS\\",1]"}||{"zIndex":1,"thickness":1.378}|',
            '{"type":"DOCHEAD","ticket":50}||{"docType":"PCB","uuid":"pcb_1"}|',
            '{"type":"COMPONENT","ticket":51,"id":"pcb_c6"}||{"layerId":1,"x":500,"y":500,"angle":0,"attrs":{"Designator":"C6","Footprint":"fp_c0402"}}|',
            '{"type":"PAD_NET","ticket":52,"id":"[\\"PAD_NET\\",\\"pcb_c6\\",\\"1\\",\\"e7\\"]"}||{"padNet":"3V3"}|',
            '{"type":"LINE","ticket":53,"id":"l1"}||{"layerId":1,"netName":"3V3","startX":0,"startY":0,"endX":100,"endY":0}|',
            '{"type":"LINE","ticket":54,"id":"l2"}||{"layerId":3,"netName":"","startX":0,"startY":0,"endX":100,"endY":0}|',
            '{"type":"LINE","ticket":888,"id":"l_dead"}|||',
        ]
    )
    (tmp_path / "sch").mkdir()
    (tmp_path / "pcb").mkdir()
    (tmp_path / "sch" / "page1.esch2").write_text(sch_text, encoding="utf-8")
    (tmp_path / "pcb" / "board.epcb2").write_text(pcb_text, encoding="utf-8")
    (tmp_path / "demo.eprj3").write_text(json.dumps({"name": "Demo41140"}), encoding="utf-8")

    snap = load_project(tmp_path / "demo.eprj3")
    assert snap.project_name == "Demo41140"
    assert snap.summary["malformed_line_count"] == 0
    assert snap.summary["tombstones_dropped"] == 2
    assert snap.summary["sch_component_count"] == 1  # GND excluded, R99 tombstone dropped
    assert snap.summary["sch_net_object_count"] == 1
    assert snap.summary["track_count"] == 1  # Silkscreen LINE on layerId=3 excluded
    assert snap.sch_documents()[0].max_ticket == 999  # Tracks tombstone ticket!

    auth = snap.authoritative_components()
    assert len(auth) == 1
    assert auth[0].designator == "C6"
    assert auth[0].mount_type == "SMD"  # Zero-width hole dict NOT misclassified as THT!
    assert "3V3" in snap.pcb_nets

    # Zero-width hole SMD pad must NOT trigger CAM-02
    assert pad_has_real_hole({"hole": {"holeType": "ROUND", "width": 0, "height": 0}}) is False
    assert pad_has_real_hole({"hole": {"holeType": "ROUND", "width": 35.4, "height": 35.4}}) is True
    cam = run_cam_dfm_gate(snapshot=snap)
    assert cam.blocking_failure_count == 0


def test_zero_trust_three_state_verdict_and_checklist_bypass_fixed(tmp_path: Path) -> None:
    # 1. Clean gate + unverified boundary -> OFFLINE_CLEAN_UNVERIFIED (release_allowed is False!)
    clean_gate = GateResult(gate_id="G2-SCHEMATIC", title="Sch", status="PASS", hard_blocking=True)
    rep_offline = FabGateReport(
        project_name="Demo",
        project_path="demo",
        fabgate_version=__version__,
        gates=[clean_gate],
        unverified_boundaries=["Cold-reopen DRC not executed"],
    )
    assert rep_offline.release_verdict == "OFFLINE_CLEAN_UNVERIFIED"
    assert rep_offline.release_allowed is False

    # 2. All hard gates PASS + 0 unverified boundaries -> RELEASE_ALLOWED
    rep_full = FabGateReport(
        project_name="Demo",
        project_path="demo",
        fabgate_version=__version__,
        gates=[clean_gate],
        unverified_boundaries=[],
    )
    assert rep_full.release_verdict == "RELEASE_ALLOWED"
    assert rep_full.release_allowed is True

    # 3. G1 checklist without datasheets_dir must NOT return PASS
    chk = tmp_path / "chk.json"
    chk.write_text(json.dumps({"pre_fab": [{"id": "P1", "title": "ok", "status": "PASS"}]}), encoding="utf-8")
    snap = load_project(CASE3_DIR / "project")
    g1 = run_datasheet_gate(snap, datasheets_dir=None, checklist_path=chk)
    assert g1.status == "WARN"


def test_autofix_blocks_epro2_binary_archive(tmp_path: Path) -> None:
    fake_epro2 = tmp_path / "board.epro2"
    fake_epro2.write_bytes(b"PK\x03\x04dummy")
    with pytest.raises(ValueError, match="\\.epro2"):
        apply_safe_autofix(fake_epro2, out_dir=tmp_path / "out")


def test_cli_runner_drc_passed_is_fail_closed() -> None:
    assert EdaCliRunner._drc_passed(True) is True
    assert EdaCliRunner._drc_passed([]) is True
    assert EdaCliRunner._drc_passed(None) is False
    assert EdaCliRunner._drc_passed(False) is False
    assert EdaCliRunner._drc_passed([{"rule": "clearance"}]) is False


def test_datasheet_token_boundary_and_manifest_sha256(tmp_path: Path) -> None:
    # Exact real Board A / B family matching
    c_ablic = ComponentMeta(record_id="1", source_file="s", domain="SCH", designator="U3", manufacturer_part="S-8261ABRMD-G3RT2U")
    c_sht = ComponentMeta(record_id="2", source_file="s", domain="SCH", designator="U4", manufacturer_part="SHT40-AD1B-R2")
    c_esd = ComponentMeta(record_id="3", source_file="s", domain="SCH", designator="D2", supplier_part="C7519")

    assert _matches_pdf_filename(c_ablic, "S-8261A_ABLIC") is True
    assert _matches_pdf_filename(c_sht, "U4_Sensirion_SHT4x") is True
    assert _matches_pdf_filename(c_esd, "C75190_OtherChip") is False  # No false substring match!
    assert _matches_pdf_filename(c_esd, "USBLC6_C7519") is True

    # Manifest SHA-256 mismatch detection (DOC-04)
    ds_dir = tmp_path / "ds"
    ds_dir.mkdir()
    pdf = ds_dir / "TPS54202DDCR.pdf"
    pdf.write_bytes(b"%PDF-1.4\n%%EOF\n")
    manifest = ds_dir / "datasheets-manifest.json"
    manifest.write_text(
        json.dumps({"datasheets": [{"path": "TPS54202DDCR.pdf", "mpns": ["TPS54202DDCR"], "sha256": "0" * 64}]}),
        encoding="utf-8",
    )
    snap = load_project(CASE3_DIR / "project")
    g1 = run_datasheet_gate(snap, datasheets_dir=ds_dir)
    assert any(f.rule_id == "DOC-04" for f in g1.findings)


def test_stage3_z_axis_stackup_and_electrical_rules(tmp_path: Path) -> None:
    # Board B historical bug: H=8.5mm female + 2.5mm male = 11.0mm vs 10.0mm pogo -> OPEN CIRCUIT!
    bad_stack = ZAxisStackupSpec(
        name="BoardB-v4-bad",
        female_header_h_mm=8.50,
        female_header_tol_mm=0.15,
        male_plastic_h_mm=2.50,
        male_plastic_tol_mm=0.15,
        pogo_free_h_mm=10.00,
        pogo_bottom_out_h_mm=7.60,
    )
    ok_bad, _, f_bad = evaluate_z_axis_stackup(bad_stack)
    assert ok_bad is False
    assert f_bad is not None and f_bad.rule_id == "MECH-01"

    # Board B v5.0 locked fix: H=5.70±0.15 + 2.50±0.15 = 8.20±0.30 mm -> PASS!
    good_stack = ZAxisStackupSpec(
        name="BoardB-v5-fixed",
        female_header_h_mm=5.70,
        female_header_tol_mm=0.15,
        male_plastic_h_mm=2.50,
        male_plastic_tol_mm=0.15,
        pogo_free_h_mm=10.00,
        pogo_bottom_out_h_mm=7.60,
    )
    ok_good, m_good, f_good = evaluate_z_axis_stackup(good_stack)
    assert ok_good is True
    assert f_good is None
    assert m_good["z_gap_nom_mm"] == 8.2

    # Electrical pitfall netlist check: USBLC6 on VBUS_EXT without BAT54C + AGND without star-tie
    pcb_text = "\n".join(
        [
            '{"type":"DOCHEAD","ticket":1}||{"docType":"FOOTPRINT","uuid":"fp_esd"}|',
            '{"type":"META","ticket":2,"id":"META"}||{"title":"SOT-23-6"}|',
            '{"type":"PAD","ticket":3,"id":"e1"}||{"layerId":1,"num":"5","centerX":0,"centerY":0,"defaultPad":{"padType":"RECT","width":20,"height":20}}|',
            '{"type":"DOCHEAD","ticket":10}||{"docType":"PCB","uuid":"pcb1"}|',
            '{"type":"COMPONENT","ticket":11,"id":"c_d1"}||{"layerId":1,"x":0,"y":0,"attrs":{"Designator":"D1","Footprint":"fp_esd","Manufacturer Part":"USBLC6-2SC6"}}|',
            '{"type":"PAD_NET","ticket":12,"id":"[\\"PAD_NET\\",\\"c_d1\\",\\"5\\",\\"e1\\"]"}||{"padNet":"VBUS_EXT"}|',
            '{"type":"NET","ticket":13,"id":"[\\"NET\\",\\"AGND\\"]"}||{}|',
            '{"type":"NET","ticket":14,"id":"[\\"NET\\",\\"PGND\\"]"}||{}|',
        ]
    )
    p = tmp_path / "elec.epcb2"
    p.write_text(pcb_text, encoding="utf-8")
    snap = load_project(p)
    g3 = run_elec_mech_gate(snap, z_axis_specs=[bad_stack])
    rules = {f.rule_id for f in g3.findings}
    assert {"MECH-01", "ELEC-03", "ELEC-08"}.issubset(rules)


def test_multivendor_llm_adapter_all_four_protocols_and_benchmark(tmp_path: Path) -> None:
    snap = load_project(CASE3_DIR / "project")
    sample_json = json.dumps(
        {
            "summary": "Detected backfeed risk and missing datasheet",
            "verdict_recommendation": "BLOCK",
            "findings": [
                {
                    "rule_id": "ELEC-02",
                    "severity": "P0",
                    "designator": "U1",
                    "net": "VBUS",
                    "message": "Verify TPS54202 output ceiling < 4.75V",
                    "citation": "pitfalls-electrical.md ELEC-02",
                }
            ],
            "unverified_risks": [],
        }
    )

    def _mock_post(url: str, headers: dict, body: dict, timeout: int) -> dict:
        if "anthropic" in url:
            return {"content": [{"text": f"```json\n{sample_json}\n```"}], "usage": {"input_tokens": 100, "output_tokens": 50}}
        if "generativelanguage" in url:
            return {"candidates": [{"content": {"parts": [{"text": sample_json}]}}], "usageMetadata": {"promptTokenCount": 90, "candidatesTokenCount": 40}}
        if "11434" in url:
            return {"message": {"content": sample_json}, "prompt_eval_count": 80, "eval_count": 35}
        # OpenAI-compat with <think> block (DeepSeek-R1 / Kimi reasoning style)
        return {"choices": [{"message": {"content": f"<think>checking...</think>\n{sample_json}"}}], "usage": {"prompt_tokens": 110, "completion_tokens": 60}}

    for vendor, model in [
        ("deepseek", "deepseek-reasoner"),
        ("anthropic", "claude-sonnet-4-20250514"),
        ("gemini", "gemini-2.5-pro"),
        ("ollama", "qwen2.5:14b"),
    ]:
        cfg = LlmConfig(vendor=vendor, model=model, api_key="test-key" if vendor != "ollama" else None)
        findings, rec = run_llm_stage3_review(snap, cfg, http_post=_mock_post)
        assert rec.status == "OK"
        assert len(findings) == 1
        assert findings[0].rule_id == "ELEC-02"
        assert rec.response_sha256 is not None

    # Missing key degrades cleanly to ERROR (never crashes or fakes PASS)
    _, err_rec = run_llm_stage3_review(snap, LlmConfig(vendor="openai", api_key=""), http_post=_mock_post)
    assert err_rec.status == "ERROR"

    # Benchmark runner + canonical vendor deduplication (official rule: one vendor counted once)
    case_spec = BenchmarkCaseSpec(
        case_id="case3",
        title="Case 3 Defect Injection",
        project_path=str(CASE3_DIR / "project"),
        expected_release_verdict="RELEASE_BLOCKED",
        datasheets_dir=str(CASE3_DIR / "datasheets"),
    )
    r1 = run_vendor_benchmark(LlmConfig(vendor="deepseek", model="deepseek-chat", api_key="k"), [case_spec], http_post=_mock_post)
    r2 = run_vendor_benchmark(LlmConfig(vendor="deepseek", model="deepseek-reasoner", api_key="k"), [case_spec], http_post=_mock_post)
    r3 = run_vendor_benchmark(LlmConfig(vendor="gemini", model="gemini-2.5-pro", api_key="k"), [case_spec], http_post=_mock_post)
    assert r1.overall_pass is True
    jp, mp = write_vendor_evidence(r1, tmp_path / "evidence")
    assert jp.is_file() and mp.is_file()

    matrix = aggregate_vendor_matrix([r1, r2, r3])
    assert matrix["unique_vendors_tested"] == 2
    assert matrix["unique_vendors_passed"] == 2
    assert matrix["passed_vendors"] == ["deepseek", "gemini"]
