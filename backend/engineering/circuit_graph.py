"""[B20] Deterministic Pin-to-Net Circuit Graph Builder from netlist.json.

- ID: B20 | Job: Build deterministic optional CircuitGraph (collision-free IDs, pin-to-net edges, neutral unknown state, confirmed-only hotspot_id) strictly from netlist.json
- Depends on: B04 (schemas)
- Test: pytest tests/test_round1_upgrades.py -v
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from context.schemas import (
    CircuitGraph,
    CircuitGraphEdge,
    CircuitGraphNet,
    CircuitGraphNode,
    CircuitGraphStatus,
    DeterministicFinding,
    EvidenceItem,
)

MAX_GRAPH_NODES = 80
MAX_GRAPH_NETS = 80
MAX_GRAPH_EDGES = 240
MAX_HOTSPOT_MAP_ENTRIES = 100

_SAFE_TOKEN_RE = re.compile(r"[^A-Za-z0-9_]+")
_HOTSPOT_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z")
_CTRL_OR_HTML_RE = re.compile(r"[\x00-\x1f\x7f<>]+")
_WS_RE = re.compile(r"\s+")


def _clean_plain_text(raw: Any, max_len: int) -> str:
    text = _CTRL_OR_HTML_RE.sub(" ", str(raw or ""))
    text = _WS_RE.sub(" ", text).strip()
    return text[:max_len]


def _clean_identity_text(raw: Any) -> str:
    """Sanitize control/HTML chars while preserving full logical identity (never truncate before ID assignment)."""
    text = _CTRL_OR_HTML_RE.sub(" ", str(raw or ""))
    return _WS_RE.sub(" ", text).strip()


def _canonical_token(raw: str) -> str:
    cleaned = _SAFE_TOKEN_RE.sub("_", raw.strip()).strip("_").upper()
    return cleaned or "UNNAMED"


def _assign_stable_ids(prefix: str, raw_keys: list[str], *, max_len: int = 120) -> dict[str, str]:
    """Map raw component refs, net names, or edge keys to deterministic collision-free IDs within max_len.

    Reserves space for a deterministic SHA-256 suffix BEFORE truncating long prefixes so two long names
    sharing a prefix can never collide after slicing.
    """
    hash_len = 8
    max_tok_plain = max(8, max_len - len(prefix) - 1)
    max_tok_hashed = max(8, max_len - len(prefix) - 1 - 1 - hash_len)

    buckets: dict[str, list[str]] = {}
    for key in sorted(set(raw_keys)):
        tok = _canonical_token(key)
        # Group by the truncated plain token so long-prefix collisions are caught in the same bucket
        bucket_key = tok[:max_tok_plain]
        buckets.setdefault(bucket_key, []).append(key)

    mapping: dict[str, str] = {}
    used_ids: set[str] = set()
    for bucket_key, members in sorted(buckets.items()):
        needs_hash = len(members) > 1 or any(len(_canonical_token(m)) > max_tok_plain for m in members)
        if not needs_hash:
            m = members[0]
            cid = f"{prefix}:{bucket_key}"
            mapping[m] = cid
            used_ids.add(cid)
            continue
        for m in sorted(members):
            base_tok = _canonical_token(m)[:max_tok_hashed]
            digest = hashlib.sha256(m.encode("utf-8")).hexdigest()[:hash_len]
            cid = f"{prefix}:{base_tok}_{digest}"
            if cid in used_ids:
                digest12 = hashlib.sha256(f"{m}|dedup".encode("utf-8")).hexdigest()[:12]
                cid = f"{prefix}:{base_tok[: max(4, max_tok_hashed - 4)]}_{digest12}"
            mapping[m] = cid
            used_ids.add(cid)
    return mapping


def sanitize_confirmed_hotspots(raw_list: Any) -> set[str]:
    """Extract a bounded set of explicitly confirmed board_hotspots.json IDs."""
    if not isinstance(raw_list, (list, set, tuple)):
        return set()
    confirmed: set[str] = set()
    for item in raw_list:
        if len(confirmed) >= MAX_HOTSPOT_MAP_ENTRIES:
            break
        val = item.get("id") if isinstance(item, dict) else item
        if isinstance(val, str):
            clean = val.strip()
            if _HOTSPOT_ID_RE.fullmatch(clean):
                confirmed.add(clean)
    return confirmed


def sanitize_hotspot_map(raw_map: Any, *, confirmed_hotspots: set[str] | None = None) -> dict[str, str]:
    """Accept only explicit Role 3 hotspot mappings with safe ASCII IDs; restrict to confirmed_hotspots when provided."""
    if not isinstance(raw_map, dict):
        return {}
    clean: dict[str, str] = {}
    for k, v in raw_map.items():
        if len(clean) >= MAX_HOTSPOT_MAP_ENTRIES:
            break
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        key = k.strip()
        val = v.strip()
        if not key or not _HOTSPOT_ID_RE.fullmatch(val):
            continue
        if confirmed_hotspots is not None and val not in confirmed_hotspots:
            continue
        clean[key.upper()] = val
    return clean


def _infer_category(comp: dict[str, Any], ref: str) -> str:
    ctype = _clean_plain_text(comp.get("type", ""), 48).lower()
    if ctype:
        return ctype
    ru = ref.upper()
    if ru.startswith("R"):
        return "resistor"
    if ru.startswith("C"):
        return "capacitor"
    if ru.startswith("U"):
        return "ic"
    if ru.startswith(("Q", "M")):
        return "mosfet"
    if ru.startswith("J"):
        return "connector"
    return "unknown"


def _upgrade_status(cur: CircuitGraphStatus, new: CircuitGraphStatus) -> CircuitGraphStatus:
    rank = {"neutral": 0, "ok": 1, "warn": 2, "fail": 3}
    return new if rank[new] > rank[cur] else cur


def _apply_fault_statuses(
    *,
    all_refs_sorted: list[str],
    all_nets_sorted: list[str],
    comp_by_ref: dict[str, dict[str, Any]],
    ref_nets_upper: dict[str, set[str]],
    raw_connections: list[tuple[str, str, str]],
    circuit_info: dict[str, Any],
    deterministic_findings: list[DeterministicFinding],
) -> tuple[dict[str, CircuitGraphStatus], dict[str, CircuitGraphStatus]]:
    """Attribute honest node/net statuses strictly from deterministic solver findings (unknown stays 'neutral')."""
    finding_by_rule = {f.rule: f.status for f in deterministic_findings}
    node_status: dict[str, CircuitGraphStatus] = {r: "neutral" for r in all_refs_sorted}
    net_status: dict[str, CircuitGraphStatus] = {n: "neutral" for n in all_nets_sorted}

    i2c_rise_status = finding_by_rule.get("i2c_rise_time_check")
    i2c_rc_status = finding_by_rule.get("i2c_rc_estimate")
    i2c_addr_status = finding_by_rule.get("i2c_address_check")
    pullup_ref = str(circuit_info.get("pullup_ref") or "").strip()

    if i2c_rise_status == "FAIL" or i2c_rc_status in ("FAIL", "WARN"):
        edge_lvl: CircuitGraphStatus = "fail" if (i2c_rise_status == "FAIL" or i2c_rc_status == "FAIL") else "warn"
        for n in all_nets_sorted:
            if n.upper() in ("SDA", "SCL"):
                net_status[n] = _upgrade_status(net_status[n], edge_lvl)
        for r in all_refs_sorted:
            comp = comp_by_ref.get(r, {})
            cat = _infer_category(comp, r)
            if r == pullup_ref or (cat in ("resistor", "capacitor") and (ref_nets_upper[r] & {"SDA", "SCL"})):
                node_status[r] = _upgrade_status(node_status[r], edge_lvl)
    elif i2c_rise_status == "PASS":
        for n in all_nets_sorted:
            if n.upper() in ("SDA", "SCL"):
                net_status[n] = _upgrade_status(net_status[n], "ok")
        if pullup_ref in node_status:
            node_status[pullup_ref] = _upgrade_status(node_status[pullup_ref], "ok")

    if i2c_addr_status == "MISMATCH":
        for n in all_nets_sorted:
            if n.upper() == "SDA":
                net_status[n] = _upgrade_status(net_status[n], "warn")
        for r in all_refs_sorted:
            comp = comp_by_ref.get(r, {})
            part_l = str(comp.get("part", "")).lower()
            ctype_l = str(comp.get("type", "")).lower()
            has_sdo_pin = any(ref == r and pin.upper() == "SDO" for ref, pin, _ in raw_connections)
            if ctype_l == "sensor" or "bme280" in part_l or "bmp280" in part_l or has_sdo_pin:
                node_status[r] = _upgrade_status(node_status[r], "fail")
    elif i2c_addr_status == "PASS":
        for r in all_refs_sorted:
            comp = comp_by_ref.get(r, {})
            part_l = str(comp.get("part", "")).lower()
            ctype_l = str(comp.get("type", "")).lower()
            if ctype_l == "sensor" or "bme280" in part_l or "bmp280" in part_l:
                node_status[r] = _upgrade_status(node_status[r], "ok")

    if finding_by_rule.get("esp32_input_only_gpio_check") == "FAIL":
        bad_nets = {str(w.get("net", "")).upper() for w in circuit_info.get("wired_output_gpios", []) if isinstance(w, dict)}
        for n in all_nets_sorted:
            if n.upper() in bad_nets:
                net_status[n] = _upgrade_status(net_status[n], "fail")
        for r in all_refs_sorted:
            comp = comp_by_ref.get(r, {})
            if _infer_category(comp, r) == "mcu" or "esp32" in str(comp.get("part", "")).lower():
                node_status[r] = _upgrade_status(node_status[r], "fail")

    if finding_by_rule.get("can_termination_topology") == "FAIL":
        for n in all_nets_sorted:
            if n.upper() in ("CANH", "CANL"):
                net_status[n] = _upgrade_status(net_status[n], "fail")
        for r in all_refs_sorted:
            if ref_nets_upper[r] & {"CANH", "CANL"}:
                node_status[r] = _upgrade_status(node_status[r], "warn")

    if finding_by_rule.get("mosfet_vgs_condition") == "FAIL":
        for n in all_nets_sorted:
            if n.upper() in ("MOS_G", "GATE", "PWM_OUT"):
                net_status[n] = _upgrade_status(net_status[n], "fail")
        for r in all_refs_sorted:
            comp = comp_by_ref.get(r, {})
            if _infer_category(comp, r) in ("mosfet", "nmos", "transistor") or "irf540" in str(comp.get("part", "")).lower():
                node_status[r] = _upgrade_status(node_status[r], "fail")

    # Targeted EE beginner rule coloring: exact faulted refs & exact raw net identities ONLY; NEVER color neutral power rails
    _neutral_rails = frozenset({"3V3", "3.3V", "VDD", "VCC", "VDDIO", "GND", "VSS", "AGND", "DGND"})
    b_fault_refs = {str(x).upper() for x in (circuit_info.get("beginner_fault_refs") or [])}
    b_fault_nets = {str(x) for x in (circuit_info.get("beginner_fault_nets") or [])}
    b_warn_refs = {str(x).upper() for x in (circuit_info.get("beginner_warn_refs") or [])}
    b_warn_nets = {str(x) for x in (circuit_info.get("beginner_warn_nets") or [])}
    for r in all_refs_sorted:
        ru = r.upper()
        if ru in b_fault_refs:
            node_status[r] = _upgrade_status(node_status[r], "fail")
        elif ru in b_warn_refs:
            node_status[r] = _upgrade_status(node_status[r], "warn")
    for n in all_nets_sorted:
        if n.upper() in _neutral_rails:
            continue
        if n in b_fault_nets:
            net_status[n] = _upgrade_status(net_status[n], "fail")
        elif n in b_warn_nets:
            net_status[n] = _upgrade_status(net_status[n], "warn")

    return node_status, net_status


def build_circuit_graph(
    *,
    netlist_obj: dict[str, Any] | None,
    circuit_info: dict[str, Any],
    deterministic_findings: list[DeterministicFinding],
    evidence_items: list[EvidenceItem],
    hotspot_map: dict[str, str] | None = None,
    confirmed_hotspots: list[str] | set[str] | None = None,
) -> CircuitGraph | None:
    """Construct a deterministic pin-to-net CircuitGraph strictly from netlist.json, or None when unavailable."""
    if not isinstance(netlist_obj, dict):
        return None

    raw_comps = netlist_obj.get("components")
    raw_nets = netlist_obj.get("nets")
    comp_list = [c for c in raw_comps if isinstance(c, dict)] if isinstance(raw_comps, list) else []
    net_dict = {str(k).strip(): v for k, v in raw_nets.items() if str(k).strip() and isinstance(v, list)} if isinstance(raw_nets, dict) else {}

    if not comp_list and not net_dict:
        return None

    # Emit hotspot_id ONLY when backed by an explicit confirmed board_hotspots allowlist (never arbitrary unverified IDs)
    confirmed_set = sanitize_confirmed_hotspots(netlist_obj.get("board_hotspots"))
    confirmed_set.update(sanitize_confirmed_hotspots(confirmed_hotspots))
    hs_lookup: dict[str, str] = {}
    if confirmed_set:
        hs_lookup = sanitize_hotspot_map(netlist_obj.get("hotspot_map"), confirmed_hotspots=confirmed_set)
        hs_lookup.update(sanitize_hotspot_map(hotspot_map, confirmed_hotspots=confirmed_set))

    # Keep full un-truncated cleaned logical refs & pins as graph identity keys; truncate display fields only on output
    comp_by_ref: dict[str, dict[str, Any]] = {}
    for comp in comp_list:
        ref = _clean_identity_text(comp.get("ref", ""))
        if not ref:
            continue
        comp_by_ref.setdefault(ref, comp)

    raw_connections: list[tuple[str, str, str]] = []
    implicit_refs: set[str] = set()
    partial = False

    for net_name in sorted(net_dict.keys()):
        pins = net_dict[net_name]
        if not pins:
            partial = True
        for pin_raw in pins:
            pin_str = _clean_identity_text(pin_raw)
            if not pin_str:
                partial = True
                continue
            if "." in pin_str:
                ref_part, pin_part = pin_str.split(".", 1)
                ref_clean = ref_part.strip()
                pin_clean = pin_part.strip() or "PIN"
            else:
                ref_clean = pin_str
                pin_clean = "PIN"
                partial = True
            if not ref_clean:
                partial = True
                continue
            if ref_clean not in comp_by_ref:
                implicit_refs.add(ref_clean)
                partial = True
            raw_connections.append((ref_clean, pin_clean, net_name))

    all_refs_sorted = sorted(set(comp_by_ref.keys()) | implicit_refs)
    all_nets_sorted = sorted(net_dict.keys())
    if not all_refs_sorted or not raw_connections:
        partial = True

    truncated = False
    if len(all_refs_sorted) > MAX_GRAPH_NODES:
        all_refs_sorted = all_refs_sorted[:MAX_GRAPH_NODES]
        truncated = True
    if len(all_nets_sorted) > MAX_GRAPH_NETS:
        all_nets_sorted = all_nets_sorted[:MAX_GRAPH_NETS]
        truncated = True

    kept_refs = set(all_refs_sorted)
    kept_nets = set(all_nets_sorted)
    ref_to_id = _assign_stable_ids("node", all_refs_sorted, max_len=120)
    net_to_id = _assign_stable_ids("net", all_nets_sorted, max_len=120)

    ref_nets_upper: dict[str, set[str]] = {r: set() for r in all_refs_sorted}
    for ref, _pin, net_name in raw_connections:
        if ref in kept_refs and net_name in kept_nets:
            ref_nets_upper[ref].add(net_name.upper())

    node_status, net_status = _apply_fault_statuses(
        all_refs_sorted=all_refs_sorted,
        all_nets_sorted=all_nets_sorted,
        comp_by_ref=comp_by_ref,
        ref_nets_upper=ref_nets_upper,
        raw_connections=raw_connections,
        circuit_info=circuit_info,
        deterministic_findings=deterministic_findings,
    )

    nodes: list[CircuitGraphNode] = []
    for r in all_refs_sorted:
        comp = comp_by_ref.get(r, {})
        part = _clean_plain_text(comp.get("part", ""), 120)
        display_ref = r[:64]
        label = (f"{r} ({part})" if part else r)[:160]
        nodes.append(
            CircuitGraphNode(
                id=ref_to_id[r],
                ref=display_ref,
                label=label,
                part=part,
                category=_infer_category(comp, r),
                status=node_status[r],
                hotspot_id=hs_lookup.get(r.upper()),
            )
        )

    nets: list[CircuitGraphNet] = []
    for n in all_nets_sorted:
        safe_net_name = _clean_plain_text(n, 120) or "UNNAMED_NET"
        nets.append(
            CircuitGraphNet(
                id=net_to_id[n],
                name=safe_net_name,
                status=net_status[n],
                hotspot_id=hs_lookup.get(n.upper()),
            )
        )

    unique_conns = sorted({(r, p, n) for r, p, n in raw_connections if r in kept_refs and n in kept_nets})
    if len(unique_conns) > MAX_GRAPH_EDGES:
        unique_conns = unique_conns[:MAX_GRAPH_EDGES]
        truncated = True

    # Composite key uses length-prefixed encoding so colons inside names never create edge-ID collisions
    edge_raw_keys = [f"{len(r)}:{r}|{len(p)}:{p}|{len(n)}:{n}" for r, p, n in unique_conns]
    edge_id_map = _assign_stable_ids("edge", edge_raw_keys, max_len=160)
    edges: list[CircuitGraphEdge] = []
    for (r, p, n), raw_k in zip(unique_conns, edge_raw_keys):
        ns = node_status[r]
        net_s = net_status[n]
        if ns == "fail" or net_s == "fail":
            es: CircuitGraphStatus = "fail"
        elif ns == "warn" or net_s == "warn":
            es = "warn"
        elif ns == "ok" and net_s == "ok":
            es = "ok"
        else:
            es = "neutral"
        edges.append(
            CircuitGraphEdge(
                id=edge_id_map[raw_k],
                node_id=ref_to_id[r],
                pin=p[:64] or "PIN",
                net_id=net_to_id[n],
                status=es,
            )
        )

    fault_node_ids = sorted(node.id for node in nodes if node.status == "fail")
    fault_net_ids = sorted(net.id for net in nets if net.status == "fail")

    valid_ev_ids = {ev.id for ev in evidence_items}
    linked_eids: set[str] = {ev.id for ev in evidence_items if ev.source_type == "circuit"}
    for f in deterministic_findings:
        if f.status in ("FAIL", "MISMATCH", "PASS"):
            for eid in f.evidence_ids:
                if eid in valid_ev_ids:
                    linked_eids.add(eid)
    if not linked_eids and valid_ev_ids:
        linked_eids = {sorted(valid_ev_ids)[0]}

    completeness = "truncated" if truncated else ("partial" if partial else "complete")
    return CircuitGraph(
        completeness=completeness,
        source="netlist_json",
        nodes=nodes,
        nets=nets,
        edges=edges,
        fault_node_ids=fault_node_ids,
        fault_net_ids=fault_net_ids,
        evidence_ids=sorted(linked_eids),
    )
