"""Command-line interface for LCEDA-FabGate."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from . import __version__
from .eda_detector import detect_eda_client, probe_doctor


def _print_json(payload: dict) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lceda-fabgate",
        description="Zero-trust pre-fab review & manufacturing gate for EasyEDA Pro / JLCEDA Pro",
    )
    parser.add_argument("--version", action="version", version=f"lceda-fabgate {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("detect", help="Detect installed lceda-pro / easyeda-pro desktop CLI")
    sub.add_parser("doctor", help="Probe running EDA bridge status and run mode")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "detect":
        info = detect_eda_client()
        _print_json(info.to_dict())
        return 0 if info.ok else 1

    if args.command == "doctor":
        client = detect_eda_client()
        doc = probe_doctor(client)
        _print_json({"client": client.to_dict(), "doctor": doc.to_dict()})
        return 0 if doc.ok else 1

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
