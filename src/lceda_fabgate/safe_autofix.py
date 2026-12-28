"""Gate 5A: Independent-copy whitelist deterministic auto-fix engine.

Hard safety invariant:
- NEVER modifies the user's original source project directory or file.
- Clones the source into an isolated `<out_dir>/copy/` working copy first,
  records SHA-256 before and after, applies only whitelisted high-determinism
  fixes via EasyEDA Pro append-only WAL records (or tombstones), and records
  every single mutation in `AutofixSummary`.
"""

from __future__ import annotations

import copy
import json
import shutil
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .cam_dfm_gate import PASTE_DISABLE_SENTINEL_MIL, POWER_NET_HINTS, _is_paste_disabled
from .models import AutofixAction, AutofixSummary
from .smt_filter import filter_cpl_to_smt_only
from .wal_parser import (
    ComponentMeta,
    WalDocument,
    WalRecord,
    compute_path_sha256,
    load_project,
    pad_dimensions_mm,
    pad_has_real_hole,
    resolve_eprj3_root,
)


def _format_wal_line(header: dict[str, Any], payload: dict[str, Any] | None) -> str:
    h_str = json.dumps(header, ensure_ascii=False, separators=(",", ":"))
    if payload is None:
        return f"{h_str}|||"
    p_str = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return f"{h_str}||{p_str}|"


def _next_ticket(doc: WalDocument) -> int:
    main = doc.main_subdoc
    base = main.max_ticket if main is not None else doc.max_ticket
    return max(base, doc.max_ticket) + 1


def _append_lines(file_path: Path, lines: list[str]) -> None:
    if not lines:
        return
    existing = file_path.read_text(encoding="utf-8", errors="replace")
    prefix = "" if (not existing or existing.endswith("\n")) else "\n"
    with file_path.open("a", encoding="utf-8", newline="\n") as f:
        f.write(prefix + "\n".join(lines) + "\n")


def _resolve_doc_file(copy_root: Path, doc: WalDocument) -> Path:
    if copy_root.is_file():
        return copy_root
    return copy_root / doc.source_file


def _choose_canonical_value(members: list[ComponentMeta]) -> str:
    counts = Counter((m.value or "").strip() for m in members if (m.value or "").strip())
    if not counts:
        return ""
    # Highest frequency first, then longest descriptive string, then lexicographical
    return sorted(counts.items(), key=lambda kv: (-kv[1], -len(kv[0]), kv[0]))[0][0]


def _fix_bom_value_splits(
    copy_root: Path,
    sch_docs: list[WalDocument],
    sch_components: list[ComponentMeta],
) -> list[AutofixAction]:
    actions: list[AutofixAction] = []
    groups: dict[str, list[ComponentMeta]] = defaultdict(list)
    for comp in sch_components:
        if not comp.add_into_bom or comp.mount_type == "DNP":
            continue
        key = (comp.supplier_part or comp.manufacturer_part).strip()
        if key:
            groups[key].append(comp)

    doc_by_file = {d.source_file: d for d in sch_docs}
    lines_by_file: dict[str, list[str]] = defaultdict(list)
    tickets_by_file: dict[str, int] = {d.source_file: _next_ticket(d) for d in sch_docs}

    for part_key, members in sorted(groups.items()):
        distinct = {(m.value or "").strip() for m in members}
        if len(distinct) <= 1:
            continue
        canonical = _choose_canonical_value(members)
        for m in members:
            if (m.value or "").strip() == canonical:
                continue
            doc = doc_by_file.get(m.source_file)
            if doc is None:
                continue

            # Update child ATTR record if present, else update COMPONENT.attrs.Value
            attr_updated = False
            for rec in doc.by_type("ATTR"):
                if str(rec.payload.get("parentId") or "") == m.record_id and str(
                    rec.payload.get("key") or rec.payload.get("name") or ""
                ) == "Value":
                    new_header = copy.deepcopy(rec.header)
                    new_header["ticket"] = tickets_by_file[doc.source_file]
                    tickets_by_file[doc.source_file] += 1
                    new_payload = copy.deepcopy(rec.payload)
                    old_val = new_payload.get("value")
                    new_payload["value"] = canonical
                    lines_by_file[doc.source_file].append(_format_wal_line(new_header, new_payload))
                    actions.append(
                        AutofixAction(
                            fix_id="FIX-BOM-VALUE",
                            rule_id="SCH-LB-11",
                            target_file=doc.source_file,
                            record_id=rec.record_id,
                            designator=m.designator,
                            description=f"Unified hidden/visible Value for part '{part_key}' on {m.designator}.",
                            before=old_val,
                            after=canonical,
                        )
                    )
                    attr_updated = True
                    break

            if not attr_updated:
                for rec in doc.by_type("COMPONENT"):
                    if rec.record_id == m.record_id:
                        new_header = copy.deepcopy(rec.header)
                        new_header["ticket"] = tickets_by_file[doc.source_file]
                        tickets_by_file[doc.source_file] += 1
                        new_payload = copy.deepcopy(rec.payload)
                        attrs = new_payload.setdefault("attrs", {})
                        old_val = attrs.get("Value", m.value)
                        attrs["Value"] = canonical
                        lines_by_file[doc.source_file].append(_format_wal_line(new_header, new_payload))
                        actions.append(
                            AutofixAction(
                                fix_id="FIX-BOM-VALUE",
                                rule_id="SCH-LB-11",
                                target_file=doc.source_file,
                                record_id=rec.record_id,
                                designator=m.designator,
                                description=f"Unified COMPONENT.attrs.Value for part '{part_key}' on {m.designator}.",
                                before=old_val,
                                after=canonical,
                            )
                        )
                        break

    for src_file, lines in lines_by_file.items():
        _append_lines(_resolve_doc_file(copy_root, doc_by_file[src_file]), lines)
    return actions


def _fix_pcb_document(
    copy_root: Path,
    doc: WalDocument,
    comp_map: dict[str, ComponentMeta],
) -> list[AutofixAction]:
    actions: list[AutofixAction] = []
    new_lines: list[str] = []
    ticket = _next_ticket(doc)

    # 1. PAD fixes: CAM-07 zombie deletion tombstones + CAM-02 paste sentinel closure
    for rec in doc.by_type("PAD"):
        p = rec.payload
        w_mm, h_mm, ptype = pad_dimensions_mm(p)
        des = str(p.get("designator") or p.get("parentDesignator") or "").strip()
        comp = comp_map.get(des)

        if ptype == "NONE" and (w_mm <= 0.001 and h_mm <= 0.001):
            tomb_header = copy.deepcopy(rec.header)
            tomb_header["ticket"] = ticket
            ticket += 1
            new_lines.append(_format_wal_line(tomb_header, None))
            actions.append(
                AutofixAction(
                    fix_id="FIX-ZOMBIE-PAD",
                    rule_id="CAM-07",
                    target_file=doc.source_file,
                    record_id=rec.record_id,
                    designator=des or None,
                    description="Emitted WAL tombstone to remove zero-size padType='NONE' zombie pad.",
                    before={"padType": ptype},
                    after=None,
                )
            )
            continue

        layer_id = p.get("layerId")
        has_hole = pad_has_real_hole(p)
        is_tht_or_pogo = (
            layer_id == 12
            or has_hole
            or des.upper().startswith(("PG", "JX"))
            or (comp is not None and comp.mount_type in {"THT", "DNP"})
            or bool(p.get("isPogo") or p.get("isDnp"))
        )
        if is_tht_or_pogo:
            top_exp = p.get("topPasteExpansion", p.get("pasteMaskExpansion"))
            bot_exp = p.get("bottomPasteExpansion")
            needs_fix = (
                p.get("pasteMaskEnabled") is True
                or (top_exp is not None and not _is_paste_disabled(top_exp))
                or (bot_exp is not None and not _is_paste_disabled(bot_exp))
                or (layer_id == 1 and comp is not None and comp.mount_type in {"THT", "DNP"} and not _is_paste_disabled(top_exp))
            )
            if needs_fix:
                upd_header = copy.deepcopy(rec.header)
                upd_header["ticket"] = ticket
                ticket += 1
                upd_payload = copy.deepcopy(p)
                upd_payload["topPasteExpansion"] = PASTE_DISABLE_SENTINEL_MIL
                upd_payload["bottomPasteExpansion"] = PASTE_DISABLE_SENTINEL_MIL
                upd_payload["pasteMaskEnabled"] = False
                new_lines.append(_format_wal_line(upd_header, upd_payload))
                actions.append(
                    AutofixAction(
                        fix_id="FIX-PASTE-SENTINEL",
                        rule_id="CAM-02",
                        target_file=doc.source_file,
                        record_id=rec.record_id,
                        designator=des or None,
                        description="Closed solder paste on THT/pogo/DNP pad via -3937.008 mil sentinel.",
                        before={"topPasteExpansion": top_exp, "bottomPasteExpansion": bot_exp},
                        after={
                            "topPasteExpansion": PASTE_DISABLE_SENTINEL_MIL,
                            "bottomPasteExpansion": PASTE_DISABLE_SENTINEL_MIL,
                        },
                    )
                )

    # 2. CAM-04: Power copper pour trackConnectMode=0, singleLayerPadModel=1, unique priorities
    pours = doc.by_type("POUR") + doc.by_type("COPPER_AREA")
    used_priorities_by_layer: dict[Any, set[int]] = defaultdict(set)
    for rec in pours:
        p = rec.payload
        net = str(p.get("netName") or p.get("net") or "").strip()
        is_power = any(tok in net.upper() for tok in POWER_NET_HINTS)
        layer_id = p.get("layerId")
        prio = p.get("priority", p.get("pourPriority"))
        prio_int = int(prio) if isinstance(prio, (int, float)) else None

        changed = False
        upd_payload = copy.deepcopy(p)
        before_state: dict[str, Any] = {}
        after_state: dict[str, Any] = {}

        if is_power:
            if p.get("trackConnectMode") is not None and int(p["trackConnectMode"]) != 0:
                before_state["trackConnectMode"] = p["trackConnectMode"]
                upd_payload["trackConnectMode"] = 0
                after_state["trackConnectMode"] = 0
                changed = True
            if p.get("singleLayerPadModel") is not None and int(p["singleLayerPadModel"]) != 1:
                before_state["singleLayerPadModel"] = p["singleLayerPadModel"]
                upd_payload["singleLayerPadModel"] = 1
                after_state["singleLayerPadModel"] = 1
                changed = True

        if prio_int is not None:
            if prio_int in used_priorities_by_layer[layer_id]:
                new_prio = max(used_priorities_by_layer[layer_id]) + 1
                prio_key = "priority" if "priority" in p else "pourPriority"
                before_state[prio_key] = prio_int
                upd_payload[prio_key] = new_prio
                after_state[prio_key] = new_prio
                used_priorities_by_layer[layer_id].add(new_prio)
                changed = True
            else:
                used_priorities_by_layer[layer_id].add(prio_int)

        if changed:
            upd_header = copy.deepcopy(rec.header)
            upd_header["ticket"] = ticket
            ticket += 1
            new_lines.append(_format_wal_line(upd_header, upd_payload))
            actions.append(
                AutofixAction(
                    fix_id="FIX-POUR-CONNECT",
                    rule_id="CAM-04",
                    target_file=doc.source_file,
                    record_id=rec.record_id,
                    description=f"Normalized 4.1.140 pour '{net}' connection mode / unique priority.",
                    before=before_state,
                    after=after_state,
                )
            )

    # 3. CAM-06: Bottom silkscreen mirror=false
    for rec in doc.by_type("TEXT") + doc.by_type("STRING"):
        p = rec.payload
        if p.get("layerId") == 4 and (p.get("mirror") is True or p.get("isMirror") is True):
            upd_header = copy.deepcopy(rec.header)
            upd_header["ticket"] = ticket
            ticket += 1
            upd_payload = copy.deepcopy(p)
            if "mirror" in upd_payload:
                upd_payload["mirror"] = False
            if "isMirror" in upd_payload:
                upd_payload["isMirror"] = False
            new_lines.append(_format_wal_line(upd_header, upd_payload))
            actions.append(
                AutofixAction(
                    fix_id="FIX-SILK-MIRROR",
                    rule_id="CAM-06",
                    target_file=doc.source_file,
                    record_id=rec.record_id,
                    description=f"Reset bottom silkscreen text '{p.get('text', '')}' mirror flag to false.",
                    before={"mirror": p.get("mirror"), "isMirror": p.get("isMirror")},
                    after={"mirror": upd_payload.get("mirror"), "isMirror": upd_payload.get("isMirror")},
                )
            )

    if new_lines:
        _append_lines(_resolve_doc_file(copy_root, doc), new_lines)
    return actions


def apply_safe_autofix(
    source_path: str | Path,
    out_dir: str | Path,
    cpl_path: str | Path | None = None,
) -> AutofixSummary:
    """Clone `source_path` into `<out_dir>/copy/` and apply whitelisted fixes only to the copy."""
    src_raw = Path(source_path).resolve()
    out_root = Path(out_dir).resolve()
    if not src_raw.exists():
        raise FileNotFoundError(f"Source path not found: {src_raw}")
    if src_raw.is_file() and src_raw.suffix.lower() == ".epro2":
        raise ValueError(
            "Direct WAL autofix on binary .epro2 ZIP archives is blocked to prevent archive corruption; "
            "export/convert to a .eprj3 folder project first."
        )
    src, _, _ = resolve_eprj3_root(src_raw)

    # Safety guard: output directory must never be the source or inside the source directory
    if out_root == src or (src.is_dir() and src in out_root.parents):
        raise ValueError(
            f"Refusing to write autofix output inside source project directory ({src}). "
            "Specify an independent output directory."
        )

    out_root.mkdir(parents=True, exist_ok=True)
    source_sha = compute_path_sha256(src)

    copy_target = out_root / "copy" / src.name
    if copy_target.exists():
        if copy_target.is_dir():
            shutil.rmtree(copy_target)
        else:
            copy_target.unlink()
    copy_target.parent.mkdir(parents=True, exist_ok=True)

    if src.is_dir():
        shutil.copytree(src, copy_target)
    else:
        shutil.copy2(src, copy_target)

    copy_before_sha = compute_path_sha256(copy_target)
    snapshot = load_project(copy_target)
    comp_map = {c.designator: c for c in snapshot.authoritative_components() if c.designator}

    actions: list[AutofixAction] = []
    generated_files: list[str] = []

    actions.extend(_fix_bom_value_splits(copy_target, snapshot.sch_documents(), snapshot.sch_components))
    for pcb_doc in snapshot.pcb_documents():
        actions.extend(_fix_pcb_document(copy_target, pcb_doc, comp_map))

    if cpl_path is not None:
        cpl_out = out_root / "CPL_SMT_ONLY.csv"
        smt_res, _ = filter_cpl_to_smt_only(cpl_path, snapshot=snapshot, output_csv=cpl_out)
        generated_files.append(str(cpl_out).replace("\\", "/"))
        if smt_res.excluded_rows:
            actions.append(
                AutofixAction(
                    fix_id="FIX-SMT-CPL",
                    rule_id="SMT-02",
                    target_file=str(cpl_out).replace("\\", "/"),
                    description=(
                        f"Generated pure-SMT CPL excluding {len(smt_res.excluded_rows)} "
                        "low-temp THT / DNP part(s)."
                    ),
                    before=smt_res.raw_count,
                    after=len(smt_res.smt_only_rows),
                )
            )

    copy_after_sha = compute_path_sha256(copy_target)
    return AutofixSummary(
        source_path=str(src).replace("\\", "/"),
        copy_path=str(copy_target).replace("\\", "/"),
        source_sha256=source_sha,
        copy_before_sha256=copy_before_sha,
        copy_after_sha256=copy_after_sha,
        actions=actions,
        generated_files=generated_files,
    )
