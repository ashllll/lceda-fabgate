"""TDD regression tests for all findings surfaced by the final two-axis code review."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from lceda_fabgate.benchmark import BenchmarkCaseSpec, run_vendor_benchmark
from lceda_fabgate.cam_dfm_gate import run_cam_dfm_gate
from lceda_fabgate.cli_runner import EdaCliRunner
from lceda_fabgate.llm_reviewer import LlmConfig, build_stage3_prompt
from lceda_fabgate.models import EdaClientInfo
from lceda_fabgate.safe_autofix import apply_safe_autofix
from lceda_fabgate.wal_parser import load_project

CASE3_DIR = Path(__file__).resolve().parent.parent / "cases" / "case3_defect_injection"


def test_autofix_ignores_placeholder_mpns_and_emits_both_csv_and_xlsx_cpl(tmp_path: Path) -> None:
    src = tmp_path / "proj"
    (src / "sch").mkdir(parents=True)
    # Two unrelated components sharing placeholder Supplier Part "-" MUST NOT have Value unified!
    sch_text = "\n".join(
        [
            '{"type":"DOCHEAD","ticket":1}||{"docType":"SCH_PAGE","uuid":"s1"}|',
            '{"type":"COMPONENT","ticket":2,"id":"c1"}||{"x":100,"y":100,"attrs":{"Designator":"TP1","Value":"TEST_VIN","Supplier Part":"-","Add into BOM":true}}|',
            '{"type":"ATTR","ticket":3,"id":"a1"}||{"parentId":"c1","key":"Value","value":"TEST_VIN"}|',
            '{"type":"COMPONENT","ticket":4,"id":"c2"}||{"x":200,"y":100,"attrs":{"Designator":"TP2","Value":"TEST_GND","Supplier Part":"-","Add into BOM":true}}|',
            '{"type":"ATTR","ticket":5,"id":"a2"}||{"parentId":"c2","key":"Value","value":"TEST_GND"}|',
        ]
    )
    (src / "sch" / "p1.esch2").write_text(sch_text, encoding="utf-8")

    out_dir = tmp_path / "out"
    summary = apply_safe_autofix(src, out_dir=out_dir, cpl_path=CASE3_DIR / "cpl_raw.csv")
    assert not any(a.fix_id == "FIX-BOM-VALUE" for a in summary.actions)
    assert (out_dir / "CPL_SMT_ONLY.csv").is_file()
    assert (out_dir / "CPL_SMT_ONLY.xlsx").is_file()


def test_missing_explicit_gerber_dir_fails_instead_of_silently_skipping(tmp_path: Path) -> None:
    snap = load_project(CASE3_DIR / "project")
    gate = run_cam_dfm_gate(snapshot=snap, gerber_dir=tmp_path / "nonexistent_gerber_dir")
    assert gate.status == "FAIL"
    assert any(f.rule_id == "CAM-00-MISSING-GERBER" for f in gate.findings)


def test_stage3_prompt_autodiscovers_references_and_benchmark_integrates_llm_p0(tmp_path: Path) -> None:
    # 1. Auto-discovers references/pitfalls-electrical.md even when references_dir=None
    snap = load_project(CASE3_DIR / "project")
    prompt = build_stage3_prompt(snap, references_dir=None)
    assert "pitfalls-electrical.md" in prompt
    assert "ELEC-01" in prompt

    # 2. Benchmark runs single-pass audit so an LLM P0 finding turns an otherwise clean board into RELEASE_BLOCKED!
    clean_proj = tmp_path / "clean_proj"
    (clean_proj / "sch").mkdir(parents=True)
    (clean_proj / "sch" / "s1.esch2").write_text(
        '{"type":"DOCHEAD","ticket":1}||{"docType":"SCH_PAGE","uuid":"s1"}|\n'
        '{"type":"COMPONENT","ticket":2,"id":"c1"}||{"x":100,"y":100,"attrs":{"Designator":"R1","Value":"10k","Supplier Part":"C25804"}}|\n',
        encoding="utf-8",
    )

    llm_p0_json = json.dumps(
        {
            "summary": "Found critical cross-domain backfeed",
            "verdict_recommendation": "BLOCK",
            "findings": [
                {
                    "rule_id": "ELEC-01",
                    "severity": "P0",
                    "designator": "R1",
                    "net": "PG",
                    "message": "Cross-domain PG pullup exceeds VCC+0.3V",
                    "citation": "ELEC-01",
                }
            ],
            "unverified_risks": [],
        }
    )

    def _mock_post(url: str, headers: dict, body: dict, timeout: int) -> dict:
        return {"choices": [{"message": {"content": llm_p0_json}}], "usage": {"prompt_tokens": 50, "completion_tokens": 30}}

    spec = BenchmarkCaseSpec(
        case_id="clean_but_llm_blocks",
        title="LLM P0 affects release_verdict",
        project_path=str(clean_proj),
        expected_release_verdict="RELEASE_BLOCKED",
    )
    res = run_vendor_benchmark(
        LlmConfig(vendor="deepseek", model="deepseek-chat", api_key="k"),
        [spec],
        http_post=_mock_post,
    )
    assert res.overall_pass is True
    assert res.cases[0].actual_verdict == "RELEASE_BLOCKED"


def test_cli_runner_surfaces_session_close_failure_and_repours_before_gerber_export(tmp_path: Path) -> None:
    client = EdaClientInfo(
        ok=True,
        distribution="lceda-pro",
        edition="mainland",
        executable="C:/Program Files/lceda-pro/lceda-pro.exe",
        version="4.1.140",
        cli_capable=True,
        min_version_ok=True,
    )
    runner = EdaCliRunner(client=client)
    proj = tmp_path / "demo.eprj3"
    proj.write_text(json.dumps({"name": "Demo"}), encoding="utf-8")

    # Simulate close_session returning False (cleanup leak) during cold-reopen DRC
    with patch.object(runner, "open_headless_session", return_value="sess_leak"), patch.object(
        runner, "close_session", return_value=False
    ), patch.object(
        runner,
        "invoke_js",
        return_value={
            "schCheckedCount": 1,
            "schErrors": [],
            "pcbChecked": True,
            "pcbDrcRaw": [],
            "pcbDetailedCount": 0,
            "ratlineTotal": 0,
        },
    ):
        gate = runner.run_cold_reopen_drc(proj)
        assert any(o.rule_id == "CLI-CLEANUP-WARN" for o in gate.observations)

    # Verify export_manufacture_artifacts JS script calls rebuildAllCopperRegions before getGerberFile
    captured_js: list[str] = []

    def _capture_invoke(sid: str, code: str, **kwargs: object) -> dict:
        captured_js.append(code)
        return {}

    with patch.object(runner, "open_headless_session", return_value="sess_exp"), patch.object(
        runner, "close_session", return_value=True
    ), patch.object(runner, "invoke_js", side_effect=_capture_invoke):
        runner.export_manufacture_artifacts(proj, tmp_path / "mfg")

    assert len(captured_js) == 1
    assert captured_js[0].index("rebuildAllCopperRegions") < captured_js[0].index("getGerberFile")
