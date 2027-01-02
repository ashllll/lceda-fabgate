"""Gate 5A: Independent-copy whitelist deterministic auto-fix engine (EasyEDA Pro 4.1.140).

Hard safety invariants:
- NEVER modifies or deletes the user's original source project directory or file
  (checks full bidirectional containment between `src`, `out_root`, and `copy_target`).
- Blocks binary `.epro2` archives from raw text append corruption.
- Scopes every WAL edit strictly to its owning `DOCHEAD` sub-document (`main_sd.line_end`
  for `SCH_PAGE`/`PCB` edits, never blind EOF into trailing library sub-documents!).
- Preserves populated SMD signal paste on hybrid SMD+THT connectors (e.g. USB-C), only
  closing paste on DNP, pure THT, or concentric THT flange pads.
- Clones a dedicated no-paste `FOOTPRINT` UUID idempotently (keeping `META.title`
  identical to avoid `ATTRMATCHCODE`) whenever a DNP/THT instance shares a footprint
  with populated SMD siblings, preserving populated SMD solder paste 100%.
- Normalizes mutated `.esch2`/`.epcb2` files to Unix `LF` (`\\n`) with trailing newline
  and monotonic `subdoc.max_ticket + 1`, emitting authentic `HEADER|||` tombstones.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .cam_dfm_gate import PASTE_DISABLE_SENTINEL_MIL, _is_paste_disabled, _is_power_pour_net
from .models import AutofixAction, AutofixSummary
from .sch_gate import group_components_by_part
from .smt_filter import filter_cpl_to_smt_only
from .wal_parser import (
    ComponentMeta,
    PlacedPad,
    ProjectSnapshot,
    WalDocument,
    WalSubDocument,
    _polygon_path_bbox_mil,
    _decode_possible_json,
    compute_path_sha256,
    load_project,
    pad_dimensions_mm,
    pad_has_real_hole,
    resolve_eprj3_root,
)

FLOOD_GND_NETS = {"GND", "PGND", "DGND", "AGND"}


def _is_zombie_none_pad(pad: PlacedPad) -> bool:
    return pad.pad_type == "NONE" and pad.width_mm <= 0.001 and pad.height_mm <= 0.001


def _pad_requires_no_paste(pad: PlacedPad, comp: ComponentMeta | None) -> bool:
    raw = pad.raw_payload
    if bool(raw.get("isDnp") or raw.get("isPogo")):
        return True
    if pad.has_real_hole or pad.is_concentric_tht_pad:
        return True
    if comp is not None and (not comp.add_into_bom or comp.mount_type in {"DNP", "THT"}):
        return True
    return False


def verify_functional_contract_preserved(
    before: ProjectSnapshot,
    after: ProjectSnapshot,
) -> None:
    """Circuit-breaker invariant: autofix must NEVER alter designators, coordinates, nets, tracks/vias, or populated SMD paste."""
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

    pad_multiset_before = Counter(
        (p.designator, p.pad_num, p.net_name, p.layer_id, p.has_real_hole)
        for p in before.placed_pads
        if not p.is_free_pad and p.designator and not _is_zombie_none_pad(p)
    )
    pad_multiset_after = Counter(
        (p.designator, p.pad_num, p.net_name, p.layer_id, p.has_real_hole)
        for p in after.placed_pads
        if not p.is_free_pad and p.designator and not _is_zombie_none_pad(p)
    )
    if pad_multiset_before != pad_multiset_after:
        raise RuntimeError(
            "Autofix functional contract violated: component pad-to-net bindings or pad multiset changed."
        )

    for key in ("via_count", "track_count", "pour_count"):
        b_cnt = int(before.summary.get(key, 0))
        a_cnt = int(after.summary.get(key, 0))
        if a_cnt < b_cnt:
            raise RuntimeError(f"Autofix functional contract violated: {key} decreased ({b_cnt} -> {a_cnt}).")

    # Populated true-SMD pads that had open solder paste before autofix must STILL have open paste!
    before_comp_map = {c.designator: c for c in before.authoritative_components() if c.designator}
    after_pads_by_key = {
        (p.designator, p.pad_num, p.record_id): p for p in after.placed_pads if not p.is_free_pad
    }
    for bp in before.placed_pads:
        if bp.is_free_pad or bp.layer_id not in (1, 2) or _is_zombie_none_pad(bp):
            continue
        comp = before_comp_map.get(bp.designator)
        if _pad_requires_no_paste(bp, comp):
            continue
        b_exp = bp.top_paste_expansion if bp.layer_id == 1 else bp.bottom_paste_expansion
        if not _is_paste_disabled(b_exp):
            ap = after_pads_by_key.get((bp.designator, bp.pad_num, bp.record_id))
            if ap is None:
                raise RuntimeError(f"Autofix functional contract violated: populated SMD pad {bp.designator}.{bp.pad_num} vanished.")
            a_exp = ap.top_paste_expansion if ap.layer_id == 1 else ap.bottom_paste_expansion
            if _is_paste_disabled(a_exp):
                raise RuntimeError(
                    f"Autofix functional contract violated: wiped solder paste on populated SMD pad {bp.designator}.{bp.pad_num}!"
                )


def _format_wal_line(header: dict[str, Any], payload: dict[str, Any] | None) -> str:
    h_str = json.dumps(header, ensure_ascii=False, separators=(",", ":"))
    if payload is None:
        return f"{h_str}|||"
    p_str = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return f"{h_str}||{p_str}|"


def _ensure_writable(file_path: Path) -> None:
    try:
        if file_path.exists() and not (file_path.stat().st_mode & stat.S_IWRITE):
            os.chmod(file_path, stat.S_IWRITE)
    except OSError:
        pass


def _atomic_write_bytes(file_path: Path, data: bytes) -> None:
    fd, tmp_name = tempfile.mkstemp(dir=file_path.parent, prefix=f".{file_path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        _ensure_writable(file_path)
        os.replace(tmp_name, file_path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def _write_scoped_doc_edits(
    file_path: Path,
    doc: WalDocument,
    *,
    subdoc_appends: dict[int, list[str]] | None = None,
    blocks_before_main: list[list[str]] | None = None,
    main_appends: list[str] | None = None,
) -> None:
    """Apply scoped WAL edits per `DOCHEAD` sub-document and normalize file to Unix LF atomically."""
    raw_lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    sub_map = subdoc_appends or {}
    pre_main = blocks_before_main or []
    post_main = main_appends or []

    if not sub_map and not pre_main and not post_main:
        raw_bytes = file_path.read_bytes()
        if b"\r\n" in raw_bytes:
            _atomic_write_bytes(file_path, raw_bytes.replace(b"\r\n", b"\n"))
        return

    main_sd = doc.main_subdoc
    main_start_line = main_sd.line_start if main_sd is not None else (len(raw_lines) + 1)

    after_line: dict[int, list[str]] = defaultdict(list)
    for sd in doc.subdocs:
        if sd.doc_index in sub_map and sub_map[sd.doc_index]:
            after_line[sd.line_end].extend(sub_map[sd.doc_index])

    # Scope main_appends strictly to main_sd.line_end so trailing library DOCHEADs are NEVER corrupted!
    eof_appends: list[str] = []
    if post_main:
        if main_sd is not None and 1 <= main_sd.line_end <= len(raw_lines):
            after_line[main_sd.line_end].extend(post_main)
        else:
            eof_appends.extend(post_main)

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
    if eof_appends:
        out_lines.extend(eof_appends)

    for k in range(len(out_lines) - 1):
        if "||" in out_lines[k] and not out_lines[k].rstrip().endswith("|"):
            out_lines[k] = out_lines[k].rstrip() + "|"

    _atomic_write_bytes(file_path, ("\n".join(out_lines) + "\n").encode("utf-8"))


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
    groups = group_components_by_part(sch_components)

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
            old_member_val = (m.value or "").strip()
            if old_member_val == canonical:
                continue
            doc = doc_by_file.get(m.source_file)
            if doc is None:
                continue

            attr_updated = False
            for rec in doc.by_type("ATTR"):
                parent = str(rec.payload.get("parentId") or "")
                akey = str(rec.payload.get("key") or rec.payload.get("name") or "")
                if parent == m.record_id and akey == "Value":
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
                elif (
                    parent == m.record_id
                    and akey == "Name"
                    and str(rec.payload.get("value") or "").strip() == old_member_val
                ):
                    # Keep literal visible Name label consistent with unified Value
                    nh_name = copy.deepcopy(rec.header)
                    nh_name["ticket"] = tickets_by_file[doc.source_file]
                    tickets_by_file[doc.source_file] += 1
                    np_name = copy.deepcopy(rec.payload)
                    np_name["value"] = canonical
                    lines_by_file[doc.source_file].append(_format_wal_line(nh_name, np_name))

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


def _build_cloned_nopaste_footprint_block(
    fp_sub: WalSubDocument,
    new_uuid: str,
    pad_ids_to_close: set[str] | None = None,
    drop_all_paste_fills: bool = True,
) -> list[str]:
    """Clone an embedded `FOOTPRINT` sub-document closing target pads' paste & paste FILLs."""
    lines: list[str] = []
    ticket = 1
    head_payload = copy.deepcopy(fp_sub.head)
    head_payload["uuid"] = new_uuid
    lines.append(_format_wal_line({"type": "DOCHEAD", "ticket": ticket}, head_payload))
    ticket += 1

    for rec in fp_sub.records:
        rt = rec.record_type.upper()
        p = copy.deepcopy(rec.payload)
        if rt == "PAD":
            zw, zh, zpt = pad_dimensions_mm(p)
            if zpt == "NONE" and zw <= 0.001 and zh <= 0.001:
                continue
        if drop_all_paste_fills and rt in ("FILL", "POLY") and p.get("layerId") in (7, 8):
            continue
        if rt == "PAD" and (pad_ids_to_close is None or rec.record_id in pad_ids_to_close):
            p["topPasteExpansion"] = PASTE_DISABLE_SENTINEL_MIL
            p["bottomPasteExpansion"] = PASTE_DISABLE_SENTINEL_MIL
            p.pop("pasteMaskEnabled", None)
        h = copy.deepcopy(rec.header)
        h["type"] = rec.record_type
        h["ticket"] = ticket
        lines.append(_format_wal_line(h, p))
        ticket += 1
    return lines


def _replace_uuid_preserving_shape(old_val: Any, new_uuid: str) -> Any:
    if isinstance(old_val, dict):
        upd = copy.deepcopy(old_val)
        upd["uuid"] = new_uuid
        return upd
    if isinstance(old_val, str):
        s = old_val.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                obj = json.loads(s)
                if isinstance(obj, dict) and "uuid" in obj:
                    obj["uuid"] = new_uuid
                    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
            except json.JSONDecodeError:
                pass
    return new_uuid


def _pour_bbox_area(rec: Any) -> float:
    bbox = _polygon_path_bbox_mil(rec.payload.get("path"))
    if bbox is None:
        return 0.0
    return max(0.0, (bbox[2] - bbox[0]) * (bbox[3] - bbox[1]))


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
    main_ticket = max(doc.max_ticket, main_sd.max_ticket if main_sd else 0) + 1
    footprints = doc.subdocs_by_type("FOOTPRINT")
    sub_tickets: dict[int, int] = {sd.doc_index: sd.max_ticket + 1 for sd in doc.subdocs}
    emitted_clone_uuids: set[str] = set(footprints.keys())

    pcb_comp_records = {r.record_id: r for r in doc.by_type("COMPONENT")}
    pcb_fp_attrs: dict[str, Any] = {}
    for rec in doc.by_type("ATTR"):
        if str(rec.payload.get("key") or "") == "Footprint":
            pcb_fp_attrs[str(rec.payload.get("parentId") or "")] = rec

    pads_by_comp: dict[str, list[PlacedPad]] = defaultdict(list)
    for pad in doc_placed_pads:
        if not pad.is_free_pad and pad.component_id:
            pads_by_comp[pad.component_id].append(pad)

    # Group users of each footprint_uuid:
    # - populated_smd_users: instances that have >=1 SMD pad needing paste OPEN
    # - full_nopaste_users: DNP or pure THT instances needing ALL pads & paste FILLs closed
    # - partial_nopaste_users: hybrid SMD+THT instances needing ONLY specific hole/concentric pads closed
    fp_populated_smd_users: dict[str, list[str]] = defaultdict(list)
    fp_full_nopaste_users: dict[str, list[tuple[str, str]]] = defaultdict(list)
    fp_partial_nopaste_users: dict[str, list[tuple[str, str, set[str]]]] = defaultdict(list)

    seen_comp_fp: set[tuple[str, str]] = set()
    for pad in doc_placed_pads:
        if pad.is_free_pad or not pad.footprint_uuid or not pad.component_id:
            continue
        ck = (pad.component_id, pad.footprint_uuid)
        if ck in seen_comp_fp:
            continue
        seen_comp_fp.add(ck)

        comp = comp_map.get(pad.designator)
        cpads = pads_by_comp[pad.component_id]
        is_all_nopaste = comp is not None and (not comp.add_into_bom or comp.mount_type in {"DNP", "THT"})
        if not is_all_nopaste and all(_pad_requires_no_paste(p, comp) for p in cpads):
            is_all_nopaste = True

        if is_all_nopaste:
            fp_full_nopaste_users[pad.footprint_uuid].append((pad.component_id, pad.designator))
        else:
            fp_populated_smd_users[pad.footprint_uuid].append(pad.designator)
            open_tht_pad_ids = {
                p.record_id
                for p in cpads
                if p.layer_id in (1, 2)
                and _pad_requires_no_paste(p, comp)
                and (
                    p.raw_payload.get("pasteMaskEnabled") is True
                    or not _is_paste_disabled(
                        p.top_paste_expansion if p.layer_id == 1 else p.bottom_paste_expansion
                    )
                )
            }
            if open_tht_pad_ids:
                fp_partial_nopaste_users[pad.footprint_uuid].append(
                    (pad.component_id, pad.designator, open_tht_pad_ids)
                )

    # 1A. Full no-paste DNP / pure-THT footprint fixes
    for fp_uuid, targets in sorted(fp_full_nopaste_users.items()):
        fp_sub = footprints.get(fp_uuid)
        if fp_sub is None:
            continue

        # Check whether any placed pad of these targets actually has open paste on its active layer,
        # OR any footprint SMD-layer pad has open top/bottom paste (including pasteMaskEnabled=True), OR paste FILLs exist!
        target_comp_ids = {cid for cid, _ in targets}
        target_placed_open = any(
            p.layer_id in (1, 2)
            and (
                p.raw_payload.get("pasteMaskEnabled") is True
                or not _is_paste_disabled(p.top_paste_expansion if p.layer_id == 1 else p.bottom_paste_expansion)
            )
            for p in doc_placed_pads
            if p.component_id in target_comp_ids
        )
        open_smd_pads = [
            r
            for r in fp_sub.by_type("PAD")
            if int(r.payload.get("layerId") or 1) in (1, 2)
            and (
                r.payload.get("pasteMaskEnabled") is True
                or not _is_paste_disabled(r.payload.get("topPasteExpansion"))
                or not _is_paste_disabled(r.payload.get("bottomPasteExpansion"))
            )
        ]
        paste_fills = [
            r
            for r in fp_sub.by_type("FILL") + fp_sub.by_type("POLY")
            if r.payload.get("layerId") in (7, 8)
        ]
        if not target_placed_open and not paste_fills:
            continue

        is_shared_with_smd = len(fp_populated_smd_users.get(fp_uuid, [])) > 0
        if is_shared_with_smd:
            new_uuid = hashlib.sha256(f"{fp_uuid}:nopaste".encode("utf-8")).hexdigest()[:16]
            if new_uuid not in emitted_clone_uuids:
                emitted_clone_uuids.add(new_uuid)
                blocks_before_main.append(_build_cloned_nopaste_footprint_block(fp_sub, new_uuid))
            for comp_id, des in targets:
                if comp_id in pcb_fp_attrs:
                    arec = pcb_fp_attrs[comp_id]
                    nh = copy.deepcopy(arec.header)
                    nh["ticket"] = main_ticket
                    main_ticket += 1
                    np = copy.deepcopy(arec.payload)
                    np["value"] = _replace_uuid_preserving_shape(np.get("value"), new_uuid)
                    main_lines.append(_format_wal_line(nh, np))
                if comp_id in pcb_comp_records:
                    crec = pcb_comp_records[comp_id]
                    cp = crec.payload
                    need_comp_upd = (
                        isinstance(cp.get("footprint"), str) and cp.get("footprint") == fp_uuid
                    ) or (
                        isinstance(cp.get("attrs"), dict) and "Footprint" in cp["attrs"]
                    ) or (comp_id not in pcb_fp_attrs)
                    if need_comp_upd:
                        nh = copy.deepcopy(crec.header)
                        nh["ticket"] = main_ticket
                        main_ticket += 1
                        np = copy.deepcopy(cp)
                        if isinstance(np.get("footprint"), str) and np.get("footprint") == fp_uuid:
                            np["footprint"] = new_uuid
                        attrs = np.setdefault("attrs", {})
                        if "Footprint" in attrs or comp_id not in pcb_fp_attrs:
                            attrs["Footprint"] = _replace_uuid_preserving_shape(attrs.get("Footprint"), new_uuid)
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
            sd_idx = fp_sub.doc_index
            sub_tickets[sd_idx] = max(sub_tickets.get(sd_idx, 1), fp_sub.max_ticket + 1)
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

    # 1A-bis. Hybrid SMD+THT connectors: close ONLY the THT/concentric pad(s) inside fp_sub, keeping SMD signal pads open!
    for fp_uuid, h_targets in sorted(fp_partial_nopaste_users.items()):
        fp_sub = footprints.get(fp_uuid)
        if fp_sub is None:
            continue
        sd_idx = fp_sub.doc_index
        sub_tickets[sd_idx] = max(sub_tickets.get(sd_idx, 1), fp_sub.max_ticket + 1)
        pad_ids_union: set[str] = set()
        des_list: list[str] = []
        for _, des, pids in h_targets:
            pad_ids_union.update(pids)
            if des:
                des_list.append(des)
        for pad_rec in fp_sub.by_type("PAD"):
            if pad_rec.record_id not in pad_ids_union:
                continue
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
                    designator=",".join(sorted(set(des_list))) or None,
                    description=f"Closed solder paste on THT/concentric pad '{pad_rec.record_id}' of hybrid connector footprint '{fp_uuid}'.",
                    before=old_top,
                    after=PASTE_DISABLE_SENTINEL_MIL,
                )
            )

    # 1B-pre. Embedded FOOTPRINT zero-size padType="NONE" zombie pads (CAM-07)
    tombstoned_fp_pad_ids: set[str] = set()
    fp_users_by_uuid: dict[str, list[str]] = defaultdict(list)
    for pad in doc_placed_pads:
        if not pad.is_free_pad and pad.footprint_uuid and pad.designator:
            if pad.designator not in fp_users_by_uuid[pad.footprint_uuid]:
                fp_users_by_uuid[pad.footprint_uuid].append(pad.designator)
    for fp_uuid, fp_sub in sorted(footprints.items()):
        sd_idx = fp_sub.doc_index
        for pad_rec in fp_sub.by_type("PAD"):
            zw_mm, zh_mm, zptype = pad_dimensions_mm(pad_rec.payload)
            if zptype == "NONE" and zw_mm <= 0.001 and zh_mm <= 0.001:
                sub_tickets[sd_idx] = max(sub_tickets.get(sd_idx, 1), fp_sub.max_ticket + 1)
                nh = copy.deepcopy(pad_rec.header)
                nh["ticket"] = sub_tickets[sd_idx]
                sub_tickets[sd_idx] += 1
                subdoc_appends[sd_idx].append(_format_wal_line(nh, None))
                tombstoned_fp_pad_ids.add(pad_rec.record_id)
                actions.append(
                    AutofixAction(
                        fix_id="FIX-ZOMBIE-PAD",
                        rule_id="CAM-07",
                        target_file=doc.source_file,
                        record_id=pad_rec.record_id,
                        designator=",".join(fp_users_by_uuid.get(fp_uuid, [])) or None,
                        description=f"Emitted WAL tombstone to remove zero-size padType='NONE' zombie pad in FOOTPRINT '{fp_uuid}'.",
                        before={"padType": zptype},
                        after=None,
                    )
                )
    if tombstoned_fp_pad_ids:
        for pn_rec in doc.by_type("PAD_NET"):
            raw_pn_id = _decode_possible_json(pn_rec.record_id)
            if isinstance(raw_pn_id, list) and len(raw_pn_id) >= 4 and str(raw_pn_id[3]) in tombstoned_fp_pad_ids:
                nh = copy.deepcopy(pn_rec.header)
                nh["ticket"] = main_ticket
                main_ticket += 1
                main_lines.append(_format_wal_line(nh, None))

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
            or (comp is not None and (not comp.add_into_bom or comp.mount_type in {"THT", "DNP"}))
            or bool(p.get("isPogo") or p.get("isDnp"))
        )
        if layer_id in (1, 2) and is_tht_or_dnp:
            top_exp = p.get("topPasteExpansion", p.get("pasteMaskExpansion"))
            bot_exp = p.get("bottomPasteExpansion")
            active_exp = top_exp if layer_id == 1 else bot_exp
            if p.get("pasteMaskEnabled") is True or not _is_paste_disabled(active_exp):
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
                        before={"topPasteExpansion": top_exp, "bottomPasteExpansion": bot_exp},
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

    for _layer_id, layer_pours in pours_by_layer.items():
        used_orders: set[int] = set()
        non_gnd = [
            r
            for r in layer_pours
            if str(r.payload.get("netName") or r.payload.get("net") or "").strip().upper() not in FLOOD_GND_NETS
        ]
        # Sort GND/PGND pours by (bbox area, existing order) so the true whole-board flood pour sits last!
        def _gnd_sort_key(r: Any) -> tuple[float, int]:
            pl = r.payload
            ok = "order" if "order" in pl else ("priority" if "priority" in pl else "pourPriority")
            cur_o = int(pl.get(ok, 0)) if isinstance(pl.get(ok), (int, float)) else 0
            return (_pour_bbox_area(r), cur_o)

        gnd_pours = sorted(
            (
                r
                for r in layer_pours
                if str(r.payload.get("netName") or r.payload.get("net") or "").strip().upper() in FLOOD_GND_NETS
            ),
            key=_gnd_sort_key,
        )

        non_gnd_boxes: list[tuple[int, float, tuple[float, float, float, float] | None]] = []
        for rec in non_gnd + gnd_pours:
            p = rec.payload
            net = str(p.get("netName") or p.get("net") or "").strip()
            name = str(p.get("name") or rec.record_id)
            is_power = _is_power_pour_net(net, name)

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
                pbbox = _polygon_path_bbox_mil(p.get("path"))
                parea = _pour_bbox_area(rec)
                if net.upper() not in FLOOD_GND_NETS:
                    while new_ord in used_orders:
                        new_ord += 1
                    non_gnd_boxes.append((new_ord, parea, pbbox))
                else:
                    # Any flood GND/PGND/AGND pour larger than (or unboxed with) an overlapping non-GND pour MUST sit after it
                    overlapping_non_gnd = [
                        ng_ord
                        for ng_ord, ng_area, ng_bbox in non_gnd_boxes
                        if (
                            pbbox is None
                            or ng_bbox is None
                            or (
                                parea >= ng_area
                                and not (
                                    pbbox[2] < ng_bbox[0]
                                    or ng_bbox[2] < pbbox[0]
                                    or pbbox[3] < ng_bbox[1]
                                    or ng_bbox[3] < pbbox[1]
                                )
                            )
                        )
                    ]
                    if overlapping_non_gnd and new_ord <= max(overlapping_non_gnd):
                        new_ord = max(overlapping_non_gnd) + 1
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
        if rec.record_type.upper() == "ATTR" and not (
            bool(p.get("valueVisible")) or bool(p.get("keyVisible"))
        ):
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


def _paths_overlap(a: Path, b: Path) -> bool:
    ra = a.resolve()
    rb = b.resolve()
    return ra == rb or rb in ra.parents or ra in rb.parents


def _rmtree_force(target: Path) -> None:
    if sys.version_info >= (3, 12):
        def _handle_readonly_exc(func: Any, p: str, _exc: BaseException) -> None:
            os.chmod(p, stat.S_IWRITE)
            func(p)

        shutil.rmtree(target, onexc=_handle_readonly_exc)
    else:
        def _handle_readonly(func: Any, p: str, _exc: Any) -> None:
            os.chmod(p, stat.S_IWRITE)
            func(p)

        shutil.rmtree(target, onerror=_handle_readonly)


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
    if src_raw.is_file() and (src_raw.suffix.lower() == ".epro2" or zipfile.is_zipfile(src_raw)):
        raise ValueError(
            "Direct WAL autofix on binary .epro2/.zip archives is blocked to prevent archive corruption; "
            "export/convert to a .eprj3 folder project first."
        )
    src, _, _ = resolve_eprj3_root(src_raw)
    copy_dir = out_root / "copy"
    copy_target = copy_dir / src.name

    if (
        out_root == src
        or (src.is_dir() and src in out_root.parents)
        or _paths_overlap(src, copy_dir)
        or _paths_overlap(src, copy_target)
    ):
        raise ValueError(
            f"Refusing to write autofix output overlapping source project ({src} vs {copy_target}). "
            "Specify an independent output directory."
        )

    out_root.mkdir(parents=True, exist_ok=True)
    source_sha = compute_path_sha256(src)

    if copy_target.exists():
        if copy_target.is_dir():
            _rmtree_force(copy_target)
        else:
            _ensure_writable(copy_target)
            copy_target.unlink()
    copy_target.parent.mkdir(parents=True, exist_ok=True)

    if src.is_dir():
        shutil.copytree(
            src,
            copy_target,
            ignore=shutil.ignore_patterns(".git", ".work", "__pycache__"),
        )
        for p_copied in copy_target.rglob("*"):
            _ensure_writable(p_copied)
    else:
        shutil.copy2(src, copy_target)
        _ensure_writable(copy_target)

    copy_before_sha = compute_path_sha256(copy_target)
    snapshot = load_project(copy_target)
    inv_errors = snapshot.input_validation_errors()
    if inv_errors:
        if copy_target.is_dir():
            _rmtree_force(copy_target)
        else:
            copy_target.unlink(missing_ok=True)
        raise ValueError(inv_errors[0])
    comp_map = {c.designator: c for c in snapshot.authoritative_components() if c.designator}

    actions: list[AutofixAction] = []
    generated_files: list[str] = []

    try:
        actions.extend(_fix_bom_value_splits(copy_target, snapshot.sch_documents(), snapshot.sch_components))
        for pcb_doc in snapshot.pcb_documents():
            doc_pads = [p for p in snapshot.placed_pads if p.source_file == pcb_doc.source_file]
            actions.extend(_fix_pcb_document(copy_target, pcb_doc, comp_map, doc_pads))

        after_snapshot = load_project(copy_target)
        verify_functional_contract_preserved(snapshot, after_snapshot)
    except Exception:
        if copy_target.exists():
            if copy_target.is_dir():
                _rmtree_force(copy_target)
            else:
                copy_target.unlink(missing_ok=True)
        raise

    if cpl_path is not None:
        cpl_out = out_root / "CPL_SMT_ONLY.csv"
        cpl_xlsx_out = out_root / "CPL_SMT_ONLY.xlsx"
        smt_res, _ = filter_cpl_to_smt_only(
            cpl_path,
            snapshot=after_snapshot,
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
