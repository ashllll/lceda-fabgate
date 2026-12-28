"""Gate 5A: Independent-copy whitelist deterministic auto-fix engine (EasyEDA Pro 4.1.140).

Hard safety invariants:
- NEVER modifies the user's original source project directory or file.
- Blocks binary `.epro2` archives from raw text append corruption.
- Scopes every WAL edit strictly to its owning `DOCHEAD` sub-document (never appends
  footprint-local `PAD` records at EOF into the `PCB` sub-document!).
- Clones a dedicated no-paste `FOOTPRINT` UUID (keeping `META.title` identical to avoid
  `ATTRMATCHCODE`) whenever a DNP/THT instance shares a footprint with populated SMD
  siblings, preserving populated SMD solder paste 100%.
- Normalizes mutated `.esch2`/`.epcb2` files to Unix `LF` (`\\n`) with trailing newline
  and monotonic `subdoc.max_ticket + 1`, emitting authentic `HEADER|||` tombstones and
  never injecting non-schema fields like `pasteMaskEnabled`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .cam_dfm_gate import PASTE_DISABLE_SENTINEL_MIL, POWER_NET_HINTS, _is_paste_disabled
from .models import AutofixAction, AutofixSummary
from .sch_gate import PLACEHOLDER_MPNS
from .smt_filter import filter_cpl_to_smt_only
from .wal_parser import (
    ComponentMeta,
    PlacedPad,
    ProjectSnapshot,
    WalDocument,
    WalSubDocument,
    compute_path_sha256,
    load_project,
    pad_dimensions_mm,
    pad_has_real_hole,
    resolve_eprj3_root,
)


def verify_functional_contract_preserved(
    before: ProjectSnapshot,
    after: ProjectSnapshot,
) -> None:
    """Circuit-breaker invariant: autofix must NEVER alter component designators, coordinates, or pad-to-net bindings."""
    before_mal = int(before.summary.get("malformed_line_count", 0))
    after_mal = int(after.summary.get("malformed_line_count", 0))
    if after_mal > before_mal:
        raise RuntimeError(
            f"Autofix functional contract violated: introduced malformed WAL lines ({before_mal} -> {after_mal})."
        )

    sch_before = sorted(c.designator for c in before.sch_components if c.designator)
    sch_after = sorted(c.designator for c in after.sch_components if c.designator)
    if sch_before != sch_after:
        raise RuntimeError("Autofix functional contract violated: schematic designator set changed.")

    coords_before = sorted(
        (
            c.designator,
            round(c.x or 0.0, 3),
            round(c.y or 0.0, 3),
            round(c.angle or 0.0, 3),
            c.layer_id,
        )
        for c in before.pcb_components
        if c.designator
    )
    coords_after = sorted(
        (
            c.designator,
            round(c.x or 0.0, 3),
            round(c.y or 0.0, 3),
            round(c.angle or 0.0, 3),
            c.layer_id,
        )
        for c in after.pcb_components
        if c.designator
    )
    if coords_before != coords_after:
        raise RuntimeError("Autofix functional contract violated: PCB component coordinate/placement changed.")

    pad_nets_before = {
        (p.designator, p.pad_num, p.net_name)
        for p in before.placed_pads
        if not p.is_free_pad and p.designator
    }
    pad_nets_after = {
        (p.designator, p.pad_num, p.net_name)
        for p in after.placed_pads
        if not p.is_free_pad and p.designator
    }
    if pad_nets_before != pad_nets_after:
        diff = pad_nets_before.symmetric_difference(pad_nets_after)
        raise RuntimeError(
            f"Autofix functional contract violated: component pad-to-net bindings changed ({sorted(diff)[:5]})."
        )


def _format_wal_line(header: dict[str, Any], payload: dict[str, Any] | None) -> str:
    h_str = json.dumps(header, ensure_ascii=False, separators=(",", ":"))
    if payload is None:
        return f"{h_str}|||"
    p_str = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return f"{h_str}||{p_str}|"


def _write_scoped_doc_edits(
    file_path: Path,
    doc: WalDocument,
    *,
    subdoc_appends: dict[int, list[str]] | None = None,
    blocks_before_main: list[list[str]] | None = None,
    main_appends: list[str] | None = None,
) -> None:
    """Apply scoped WAL edits per `DOCHEAD` sub-document and normalize file to Unix LF."""
    raw_lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    sub_map = subdoc_appends or {}
    pre_main = blocks_before_main or []
    post_main = main_appends or []

    if not sub_map and not pre_main and not post_main:
        # Still normalize CRLF -> LF if needed on touched copy? Only write if CRLF exists.
        raw_bytes = file_path.read_bytes()
        if b"\r\n" in raw_bytes:
            file_path.write_bytes(raw_bytes.replace(b"\r\n", b"\n"))
        return

    main_sd = doc.main_subdoc
    main_start_line = main_sd.line_start if main_sd is not None else (len(raw_lines) + 1)

    # Map 1-based line_end -> lines to insert immediately after that line
    after_line: dict[int, list[str]] = defaultdict(list)
    for sd in doc.subdocs:
        if sd.doc_index in sub_map and sub_map[sd.doc_index]:
            after_line[sd.line_end].extend(sub_map[sd.doc_index])

    before_line: dict[int, list[str]] = defaultdict(list)
    for blk in pre_main:
        before_line[main_start_line].extend(blk)

    out_lines: list[str] = []
    for idx_1based, ln in enumerate(raw_lines, start=1):
        if idx_1based in before_line:
            out_lines.extend(before_line[idx_1based])
        out_lines.append(ln)
        if idx_1based in after_line:
            out_lines.extend(after_line[idx_1based])

    if main_start_line > len(raw_lines) and main_start_line in before_line:
        out_lines.extend(before_line[main_start_line])
    if post_main:
        out_lines.extend(post_main)

    file_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8", newline="\n")


def _resolve_doc_file(copy_root: Path, doc: WalDocument) -> Path:
    if copy_root.is_file():
        return copy_root
    return copy_root / doc.source_file


def _choose_canonical_value(members: list[ComponentMeta]) -> str:
    counts = Counter((m.value or "").strip() for m in members if (m.value or "").strip())
    if not counts:
        return ""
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
        if key and key.upper() not in PLACEHOLDER_MPNS:
            groups[key].append(comp)

    doc_by_file = {d.source_file: d for d in sch_docs}
    lines_by_file: dict[str, list[str]] = defaultdict(list)
    tickets_by_file: dict[str, int] = {
        d.source_file: (max(d.max_ticket, d.main_subdoc.max_ticket if d.main_subdoc else 0) + 1)
        for d in sch_docs
    }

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
                    attr_updated = True
                    actions.append(
                        AutofixAction(
                            fix_id="FIX-BOM-VALUE",
                            rule_id="SCH-LB-11",
                            target_file=doc.source_file,
                            record_id=rec.record_id,
                            designator=m.designator,
                            description=f"Unified ATTR Value for part '{part_key}' on {m.designator}.",
                            before=old_val,
                            after=canonical,
                        )
                    )
                    break

            for rec in doc.by_type("COMPONENT"):
                if rec.record_id == m.record_id:
                    raw_attrs = rec.payload.get("attrs")
                    if not attr_updated or (isinstance(raw_attrs, dict) and "Value" in raw_attrs):
                        new_header = copy.deepcopy(rec.header)
                        new_header["ticket"] = tickets_by_file[doc.source_file]
                        tickets_by_file[doc.source_file] += 1
                        new_payload = copy.deepcopy(rec.payload)
                        attrs = new_payload.setdefault("attrs", {})
                        old_val = attrs.get("Value", m.value)
                        attrs["Value"] = canonical
                        lines_by_file[doc.source_file].append(_format_wal_line(new_header, new_payload))
                        if not attr_updated:
                            actions.append(
                                AutofixAction(
                                    fix_id="FIX-BOM-VALUE",
                                    rule_id="SCH-LB-11",
                                    target_file=doc.source_file,
                                    record_id=rec.record_id,
                                    designator=m.designator,
                                    description=f"Unified Value for part '{part_key}' on {m.designator}.",
                                    before=old_val,
                                    after=canonical,
                                )
                            )
                    break

    for src_file, doc in doc_by_file.items():
        _write_scoped_doc_edits(
            _resolve_doc_file(copy_root, doc),
            doc,
            main_appends=lines_by_file.get(src_file, []),
        )
    return actions


def _build_cloned_nopaste_footprint_block(fp_sub: WalSubDocument, new_uuid: str) -> list[str]:
    """Clone an embedded `FOOTPRINT` sub-document with all paste apertures & layer 7/8 FILLs closed."""
    lines: list[str] = []
    ticket = 1
    head_payload = copy.deepcopy(fp_sub.head)
    head_payload["uuid"] = new_uuid
    lines.append(_format_wal_line({"type": "DOCHEAD", "ticket": ticket}, head_payload))
    ticket += 1

    for rec in fp_sub.records:
        rt = rec.record_type.upper()
        p = copy.deepcopy(rec.payload)
        if rt in ("FILL", "POLY") and p.get("layerId") in (7, 8):
            continue
        if rt == "PAD":
            p["topPasteExpansion"] = PASTE_DISABLE_SENTINEL_MIL
            p["bottomPasteExpansion"] = PASTE_DISABLE_SENTINEL_MIL
            p.pop("pasteMaskEnabled", None)
        h = {"type": rec.record_type, "ticket": ticket, "id": rec.record_id}
        lines.append(_format_wal_line(h, p))
        ticket += 1
    return lines


def _fix_pcb_document(
    copy_root: Path,
    doc: WalDocument,
    comp_map: dict[str, ComponentMeta],
    doc_placed_pads: list[PlacedPad],
) -> list[AutofixAction]:
    actions: list[AutofixAction] = []
    subdoc_appends: dict[int, list[str]] = defaultdict(list)
    blocks_before_main: list[list[str]] = []
    main_lines: list[str] = []

    main_sd = doc.main_subdoc
    main_ticket = (max(doc.max_ticket, main_sd.max_ticket if main_sd else 0) + 1)
    footprints = doc.subdocs_by_type("FOOTPRINT")
    sub_tickets: dict[int, int] = {sd.doc_index: sd.max_ticket + 1 for sd in doc.subdocs}

    # Group PCB components using each footprint_uuid into populated-SMD vs THT/DNP
    fp_populated_smd_users: dict[str, list[str]] = defaultdict(list)
    fp_nopaste_users: dict[str, list[tuple[str, str]]] = defaultdict(list)  # (comp_record_id, designator)

    pcb_comp_records = {r.record_id: r for r in doc.by_type("COMPONENT")}
    pcb_fp_attrs: dict[str, Any] = {}
    for rec in doc.by_type("ATTR"):
        if str(rec.payload.get("key") or "") == "Footprint":
            pcb_fp_attrs[str(rec.payload.get("parentId") or "")] = rec

    pads_by_fp: dict[str, list[PlacedPad]] = defaultdict(list)
    for pad in doc_placed_pads:
        if not pad.is_free_pad and pad.footprint_uuid:
            pads_by_fp[pad.footprint_uuid].append(pad)

    seen_comp_fp: set[tuple[str, str]] = set()
    for pad in doc_placed_pads:
        if pad.is_free_pad or not pad.footprint_uuid or not pad.component_id:
            continue
        ck = (pad.component_id, pad.footprint_uuid)
        if ck in seen_comp_fp:
            continue
        seen_comp_fp.add(ck)
        comp = comp_map.get(pad.designator)
        is_dnp_or_tht = (
            (comp is not None and (not comp.add_into_bom or comp.mount_type in {"DNP", "THT"}))
            or any(p.has_real_hole for p in pads_by_fp[pad.footprint_uuid] if p.component_id == pad.component_id)
        )
        if is_dnp_or_tht:
            fp_nopaste_users[pad.footprint_uuid].append((pad.component_id, pad.designator))
        else:
            fp_populated_smd_users[pad.footprint_uuid].append(pad.designator)

    # 1A. Embedded FOOTPRINT paste fixes (cloning if shared with populated SMD siblings!)
    for fp_uuid, targets in sorted(fp_nopaste_users.items()):
        fp_sub = footprints.get(fp_uuid)
        if fp_sub is None:
            continue

        # Does this footprint actually have any open SMD-layer pad paste or layerId=7/8 paste FILL?
        open_smd_pads = [
            r
            for r in fp_sub.by_type("PAD")
            if int(r.payload.get("layerId") or 1) in (1, 2)
            and (
                not _is_paste_disabled(r.payload.get("topPasteExpansion"))
                or (
                    r.payload.get("bottomPasteExpansion") is not None
                    and not _is_paste_disabled(r.payload.get("bottomPasteExpansion"))
                )
            )
        ]
        paste_fills = [
            r
            for r in fp_sub.by_type("FILL") + fp_sub.by_type("POLY")
            if r.payload.get("layerId") in (7, 8)
        ]
        if not open_smd_pads and not paste_fills:
            continue

        is_shared_with_smd = len(fp_populated_smd_users.get(fp_uuid, [])) > 0
        if is_shared_with_smd:
            new_uuid = hashlib.sha256(f"{fp_uuid}:nopaste".encode("utf-8")).hexdigest()[:16]
            blocks_before_main.append(_build_cloned_nopaste_footprint_block(fp_sub, new_uuid))
            for comp_id, des in targets:
                if comp_id in pcb_fp_attrs:
                    arec = pcb_fp_attrs[comp_id]
                    nh = copy.deepcopy(arec.header)
                    nh["ticket"] = main_ticket
                    main_ticket += 1
                    np = copy.deepcopy(arec.payload)
                    np["value"] = new_uuid
                    main_lines.append(_format_wal_line(nh, np))
                elif comp_id in pcb_comp_records:
                    crec = pcb_comp_records[comp_id]
                    nh = copy.deepcopy(crec.header)
                    nh["ticket"] = main_ticket
                    main_ticket += 1
                    np = copy.deepcopy(crec.payload)
                    np.setdefault("attrs", {})["Footprint"] = new_uuid
                    main_lines.append(_format_wal_line(nh, np))

                actions.append(
                    AutofixAction(
                        fix_id="FIX-PASTE-CLONE-FP",
                        rule_id="CAM-02",
                        target_file=doc.source_file,
                        record_id=comp_id,
                        designator=des or None,
                        description=(
                            f"Cloned dedicated no-paste FOOTPRINT '{new_uuid}' for DNP/THT {des} "
                            f"(preserving shared SMD footprint '{fp_uuid}')."
                        ),
                        before=fp_uuid,
                        after=new_uuid,
                    )
                )
        else:
            # Unshared THT/DNP footprint: patch strictly inside fp_sub's own DOCHEAD scope!
            sd_idx = fp_sub.doc_index
            for pad_rec in open_smd_pads:
                nh = copy.deepcopy(pad_rec.header)
                nh["ticket"] = sub_tickets[sd_idx]
                sub_tickets[sd_idx] += 1
                np = copy.deepcopy(pad_rec.payload)
                old_top = np.get("topPasteExpansion")
                np["topPasteExpansion"] = PASTE_DISABLE_SENTINEL_MIL
                np["bottomPasteExpansion"] = PASTE_DISABLE_SENTINEL_MIL
                np.pop("pasteMaskEnabled", None)
                subdoc_appends[sd_idx].append(_format_wal_line(nh, np))
                actions.append(
                    AutofixAction(
                        fix_id="FIX-PASTE-SENTINEL",
                        rule_id="CAM-02",
                        target_file=doc.source_file,
                        record_id=pad_rec.record_id,
                        designator=",".join(d for _, d in targets if d) or None,
                        description=f"Closed solder paste inside FOOTPRINT '{fp_uuid}' via -3937.008 mil sentinel.",
                        before=old_top,
                        after=PASTE_DISABLE_SENTINEL_MIL,
                    )
                )
            for fill_rec in paste_fills:
                nh = copy.deepcopy(fill_rec.header)
                nh["ticket"] = sub_tickets[sd_idx]
                sub_tickets[sd_idx] += 1
                subdoc_appends[sd_idx].append(_format_wal_line(nh, None))
                actions.append(
                    AutofixAction(
                        fix_id="FIX-PASTE-FILL-TOMB",
                        rule_id="CAM-02",
                        target_file=doc.source_file,
                        record_id=fill_rec.record_id,
                        designator=",".join(d for _, d in targets if d) or None,
                        description=f"Tombstoned layerId={fill_rec.payload.get('layerId')} paste FILL inside FOOTPRINT '{fp_uuid}'.",
                        before=fill_rec.payload.get("layerId"),
                        after=None,
                    )
                )

    # 1B. Free top-level PAD fixes inside main PCB sub-document (CAM-07 zombie + legacy free THT/DNP pads)
    for rec in doc.by_type("PAD"):
        p = rec.payload
        w_mm, h_mm, ptype = pad_dimensions_mm(p)
        des = str(p.get("designator") or p.get("parentDesignator") or "").strip()
        comp = comp_map.get(des)

        if ptype == "NONE" and (w_mm <= 0.001 and h_mm <= 0.001):
            tomb_header = copy.deepcopy(rec.header)
            tomb_header["ticket"] = main_ticket
            main_ticket += 1
            main_lines.append(_format_wal_line(tomb_header, None))
            actions.append(
                AutofixAction(
                    fix_id="FIX-ZOMBIE-PAD",
                    rule_id="CAM-07",
                    target_file=doc.source_file,
                    record_id=rec.record_id,
                    designator=des or None,
                    description="Emitted WAL tombstone to remove zero-size padType='NONE' free zombie pad.",
                    before={"padType": ptype},
                    after=None,
                )
            )
            continue

        layer_id = int(p.get("layerId") or 1)
        has_hole = pad_has_real_hole(p)
        is_tht_or_dnp = (
            has_hole
            or des.upper().startswith(("PG", "JX"))
            or (comp is not None and (not comp.add_into_bom or comp.mount_type in {"THT", "DNP"}))
            or bool(p.get("isPogo") or p.get("isDnp"))
        )
        if layer_id in (1, 2) and is_tht_or_dnp:
            top_exp = p.get("topPasteExpansion", p.get("pasteMaskExpansion"))
            bot_exp = p.get("bottomPasteExpansion")
            if p.get("pasteMaskEnabled") is True or not _is_paste_disabled(top_exp) or (
                bot_exp is not None and not _is_paste_disabled(bot_exp)
            ):
                upd_header = copy.deepcopy(rec.header)
                upd_header["ticket"] = main_ticket
                main_ticket += 1
                upd_payload = copy.deepcopy(p)
                upd_payload["topPasteExpansion"] = PASTE_DISABLE_SENTINEL_MIL
                upd_payload["bottomPasteExpansion"] = PASTE_DISABLE_SENTINEL_MIL
                upd_payload.pop("pasteMaskEnabled", None)
                main_lines.append(_format_wal_line(upd_header, upd_payload))
                actions.append(
                    AutofixAction(
                        fix_id="FIX-PASTE-SENTINEL",
                        rule_id="CAM-02",
                        target_file=doc.source_file,
                        record_id=rec.record_id,
                        designator=des or None,
                        description="Closed solder paste on free THT/pogo/DNP pad via -3937.008 mil sentinel.",
                        before={"topPasteExpansion": top_exp},
                        after={"topPasteExpansion": PASTE_DISABLE_SENTINEL_MIL},
                    )
                )

    # 2A. CAM-04: Fix RULE["RULE","COPPER","copperRegion"] track NON_CONNECT -> DIRECT
    for rule_rec in doc.by_type("RULE"):
        if "copperRegion" not in rule_rec.record_id:
            continue
        upd_payload = copy.deepcopy(rule_rec.payload)
        rctx = upd_payload.get("ruleContext") or {}
        track_cfg = rctx.get("track") or {}
        changed_rule = False
        for entry in track_cfg.get("content") or []:
            if isinstance(entry, dict) and str(entry.get("connType", "")).upper() == "NON_CONNECT":
                entry["connType"] = "DIRECT"
                changed_rule = True
        if changed_rule:
            nh = copy.deepcopy(rule_rec.header)
            nh["ticket"] = main_ticket
            main_ticket += 1
            main_lines.append(_format_wal_line(nh, upd_payload))
            actions.append(
                AutofixAction(
                    fix_id="FIX-POUR-RULE",
                    rule_id="CAM-04",
                    target_file=doc.source_file,
                    record_id=rule_rec.record_id,
                    description="Fixed RULE copperRegion track connType from 'NON_CONNECT' to 'DIRECT'.",
                    before="NON_CONNECT",
                    after="DIRECT",
                )
            )

    # 2B. CAM-04: Fix POUR order uniqueness & local-power-below-GND flood ordering
    pours = doc.by_type("POUR") + doc.by_type("COPPER_AREA")
    pours_by_layer: dict[Any, list[Any]] = defaultdict(list)
    for rec in pours:
        pours_by_layer[rec.payload.get("layerId")].append(rec)

    for layer_id, layer_pours in pours_by_layer.items():
        # Compute desired order: non-GND pours get unique increasing orders first, GND flood pour gets highest order
        used_orders: set[int] = set()
        non_gnd = [r for r in layer_pours if str(r.payload.get("netName") or r.payload.get("net") or "").upper() != "GND"]
        gnd_pours = [r for r in layer_pours if str(r.payload.get("netName") or r.payload.get("net") or "").upper() == "GND"]

        max_non_gnd_ord = -1
        for rec in non_gnd + gnd_pours:
            p = rec.payload
            net = str(p.get("netName") or p.get("net") or "").strip()
            name = str(p.get("name") or rec.record_id)
            is_power = any(tok in net.upper() or tok in name.upper() for tok in POWER_NET_HINTS)

            upd_payload = copy.deepcopy(p)
            changed = False
            before_state: dict[str, Any] = {}
            after_state: dict[str, Any] = {}

            if is_power:
                if "trackConnectMode" in p and p["trackConnectMode"] is not None and int(p["trackConnectMode"]) != 0:
                    before_state["trackConnectMode"] = p["trackConnectMode"]
                    upd_payload["trackConnectMode"] = 0
                    after_state["trackConnectMode"] = 0
                    changed = True
                if "singleLayerPadModel" in p and p["singleLayerPadModel"] is not None and int(p["singleLayerPadModel"]) != 1:
                    before_state["singleLayerPadModel"] = p["singleLayerPadModel"]
                    upd_payload["singleLayerPadModel"] = 1
                    after_state["singleLayerPadModel"] = 1
                    changed = True

            ord_key = "order" if "order" in p else ("priority" if "priority" in p else ("pourPriority" if "pourPriority" in p else None))
            if ord_key is not None and isinstance(p.get(ord_key), (int, float)):
                cur_ord = int(p[ord_key])
                new_ord = cur_ord
                if net.upper() != "GND":
                    while new_ord in used_orders:
                        new_ord += 1
                    max_non_gnd_ord = max(max_non_gnd_ord, new_ord)
                else:
                    # If this is the highest GND flood pour and a local pour sat above it, bump GND above max_non_gnd_ord
                    if rec is gnd_pours[-1] and max_non_gnd_ord >= 0 and new_ord <= max_non_gnd_ord:
                        new_ord = max_non_gnd_ord + 1
                    while new_ord in used_orders:
                        new_ord += 1
                used_orders.add(new_ord)
                if new_ord != cur_ord:
                    before_state[ord_key] = cur_ord
                    upd_payload[ord_key] = new_ord
                    after_state[ord_key] = new_ord
                    changed = True

            if changed:
                nh = copy.deepcopy(rec.header)
                nh["ticket"] = main_ticket
                main_ticket += 1
                main_lines.append(_format_wal_line(nh, upd_payload))
                actions.append(
                    AutofixAction(
                        fix_id="FIX-POUR-CONNECT",
                        rule_id="CAM-04",
                        target_file=doc.source_file,
                        record_id=rec.record_id,
                        description=f"Normalized pour '{name}' ({net}) ordering / connection mode.",
                        before=before_state,
                        after=after_state,
                    )
                )

    # 3. CAM-06: Bottom silkscreen (layerId == 4) STRING + TEXT + visible ATTR mirror=false
    for rec in doc.by_type("STRING") + doc.by_type("TEXT") + doc.by_type("ATTR"):
        p = rec.payload
        if p.get("layerId") != 4:
            continue
        if rec.record_type.upper() == "ATTR" and not bool(p.get("valueVisible")):
            continue
        if p.get("mirror") is True or p.get("isMirror") is True:
            nh = copy.deepcopy(rec.header)
            nh["ticket"] = main_ticket
            main_ticket += 1
            upd_payload = copy.deepcopy(p)
            if "mirror" in upd_payload:
                upd_payload["mirror"] = False
            if "isMirror" in upd_payload:
                upd_payload["isMirror"] = False
            main_lines.append(_format_wal_line(nh, upd_payload))
            label = p.get("text") or p.get("value") or rec.record_id
            actions.append(
                AutofixAction(
                    fix_id="FIX-SILK-MIRROR",
                    rule_id="CAM-06",
                    target_file=doc.source_file,
                    record_id=rec.record_id,
                    description=f"Reset bottom silkscreen '{label}' mirror flag to false.",
                    before={"mirror": p.get("mirror"), "isMirror": p.get("isMirror")},
                    after={"mirror": upd_payload.get("mirror"), "isMirror": upd_payload.get("isMirror")},
                )
            )

    _write_scoped_doc_edits(
        _resolve_doc_file(copy_root, doc),
        doc,
        subdoc_appends=subdoc_appends,
        blocks_before_main=blocks_before_main,
        main_appends=main_lines,
    )
    return actions


def apply_safe_autofix(
    source_path: str | Path,
    out_dir: str | Path,
    cpl_path: str | Path | None = None,
    bom_path: str | Path | None = None,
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
        doc_pads = [p for p in snapshot.placed_pads if p.source_file == pcb_doc.source_file]
        actions.extend(_fix_pcb_document(copy_target, pcb_doc, comp_map, doc_pads))

    if cpl_path is not None:
        cpl_out = out_root / "CPL_SMT_ONLY.csv"
        cpl_xlsx_out = out_root / "CPL_SMT_ONLY.xlsx"
        smt_res, _ = filter_cpl_to_smt_only(
            cpl_path,
            snapshot=snapshot,
            output_csv=cpl_out,
            output_xlsx=cpl_xlsx_out,
            bom_path=bom_path,
        )
        generated_files.append(str(cpl_out).replace("\\", "/"))
        generated_files.append(str(cpl_xlsx_out).replace("\\", "/"))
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

    after_snapshot = load_project(copy_target)
    verify_functional_contract_preserved(snapshot, after_snapshot)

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
