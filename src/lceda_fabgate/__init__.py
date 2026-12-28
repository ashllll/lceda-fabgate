"""LCEDA-FabGate: Zero-trust pre-fab review, safe copy auto-fix & manufacturing gate."""

__version__ = "0.5.0"

from .benchmark import BenchmarkCaseSpec, aggregate_vendor_matrix, run_vendor_benchmark
from .cam_dfm_gate import run_cam_dfm_gate
from .cli_runner import EdaCliRunner
from .datasheet_gate import run_datasheet_gate
from .eda_detector import detect_eda_client, probe_doctor
from .elec_mech_gate import KeepoutCorridorSpec, ZAxisStackupSpec, evaluate_z_axis_stackup, run_elec_mech_gate
from .firmware_gate import FirmwareSpec, parse_firmware_spec, run_firmware_gate
from .llm_reviewer import VENDOR_PRESETS, LlmConfig, run_llm_stage3_review
from .pipeline import run_audit, run_autofix_pipeline
from .safe_autofix import apply_safe_autofix, verify_functional_contract_preserved
from .sch_gate import run_schematic_gate
from .smt_filter import filter_cpl_to_smt_only
from .wal_parser import load_project, pad_has_real_hole

__all__ = [
    "__version__",
    "BenchmarkCaseSpec",
    "EdaCliRunner",
    "FirmwareSpec",
    "KeepoutCorridorSpec",
    "LlmConfig",
    "VENDOR_PRESETS",
    "ZAxisStackupSpec",
    "aggregate_vendor_matrix",
    "apply_safe_autofix",
    "detect_eda_client",
    "evaluate_z_axis_stackup",
    "filter_cpl_to_smt_only",
    "load_project",
    "pad_has_real_hole",
    "parse_firmware_spec",
    "probe_doctor",
    "run_audit",
    "run_autofix_pipeline",
    "run_cam_dfm_gate",
    "run_datasheet_gate",
    "run_elec_mech_gate",
    "run_firmware_gate",
    "run_llm_stage3_review",
    "run_schematic_gate",
    "run_vendor_benchmark",
    "verify_functional_contract_preserved",
]
