"""Hardware component check plugins for Hitachi VSP REST API.

Monitors pure hardware health (no performance metrics):
- Controllers (CTL boards + sub-boards CHB/DKB/LANB + temperature status)
- Power Supply Units (PSUs)
- Cooling Fans (Fans)
- Cache Backup Modules & Batteries (BKMFs)
- Controller Chassis & Drive Boxes (CBX / DKUs)
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    Result,
    Service,
    State,
)

from cmk_addons.plugins.hitachi_vsp_rest.agent_based.common import (
    HARDWARE_DISCOVERY_DEFAULTS,
    ensure_dict_list,
    evaluate_hw_status,
    is_not_installed,
    parse_json_dict_section,
    sanitize_text,
)


def _item_key(entry: dict[str, Any], prefix: str, idx: int, id_keys: tuple[str, ...]) -> str:
    loc = sanitize_text(entry.get("location"), "", 64)
    if loc:
        return loc
    for key in id_keys:
        val = sanitize_text(entry.get(key), "", 48)
        if val:
            return f"{prefix}-{val}"
    return f"{prefix}-{idx}"


def parse_components(string_table: Any) -> dict[str, dict[str, dict[str, Any]]]:
    raw = parse_json_dict_section(string_table)
    if not raw:
        return {}

    parsed: dict[str, dict[str, dict[str, Any]]] = {
        "ctls": {},
        "psus": {},
        "fans": {},
        "bkmfs": {},
        "boxes": {},
    }

    for idx, ctl in enumerate(ensure_dict_list(raw.get("ctls")), start=1):
        key = _item_key(ctl, "CTL", idx, ("ctlId", "id"))
        parsed["ctls"][key] = ctl

    for idx, psu in enumerate(ensure_dict_list(raw.get("psus")), start=1):
        key = _item_key(psu, "PSU", idx, ("psuId", "id"))
        parsed["psus"][key] = psu

    for idx, fan in enumerate(ensure_dict_list(raw.get("fans")), start=1):
        key = _item_key(fan, "FAN", idx, ("fanId", "id"))
        parsed["fans"][key] = fan

    for idx, bkmf in enumerate(ensure_dict_list(raw.get("bkmfs")), start=1):
        key = _item_key(bkmf, "BKMF", idx, ("bkmfId", "id"))
        parsed["bkmfs"][key] = bkmf

    for idx, cbx in enumerate(ensure_dict_list(raw.get("cbxs")), start=1):
        key = _item_key(cbx, "CBX", idx, ("cbxId", "id"))
        parsed["boxes"][key] = cbx

    for idx, dku in enumerate(ensure_dict_list(raw.get("dkus")), start=1):
        key = _item_key(dku, "DKU", idx, ("dkuId", "id"))
        parsed["boxes"][key] = dku

    for idx, enc in enumerate(ensure_dict_list(raw.get("encs")), start=1):
        key = _item_key(enc, "ENC", idx, ("encId", "id"))
        if key not in parsed["boxes"]:
            parsed["boxes"][key] = enc

    return parsed


agent_section_hitachi_vsp_rest_components = AgentSection(
    name="hitachi_vsp_rest_components",
    parse_function=parse_components,
)


def _discover_category(
    category: str,
    params: Mapping[str, Any],
    section: dict[str, dict[str, dict[str, Any]]],
) -> DiscoveryResult:
    discover_not_installed = bool(params.get("discover_not_installed", False))
    for item, comp in section.get(category, {}).items():
        if is_not_installed(comp.get("status")) and not discover_not_installed:
            continue
        yield Service(item=item)


# ======================================================================
# 1. Controllers (CTL)
# ======================================================================
def discover_controllers(
    params: Mapping[str, Any],
    section: dict[str, dict[str, dict[str, Any]]],
) -> DiscoveryResult:
    yield from _discover_category("ctls", params, section)


def check_controllers(
    item: str,
    section: dict[str, dict[str, dict[str, Any]]],
) -> CheckResult:
    ctl = section.get("ctls", {}).get(item)
    if not ctl:
        return

    raw_status = sanitize_text(ctl.get("status"), "Unknown", 64)
    state = evaluate_hw_status(raw_status)
    comp_type = sanitize_text(ctl.get("type"), "Controller Board", 80)

    summary_parts = [f"Status: {raw_status}"]
    details_lines = [
        f"Location: {item}",
        f"Type: {comp_type}",
        f"Status: {raw_status}",
    ]
    if ctl.get("partNumber"):
        details_lines.append(f"Part Number: {sanitize_text(ctl['partNumber'], '', 64)}")
    if ctl.get("serialNumber"):
        details_lines.append(f"Serial Number: {sanitize_text(ctl['serialNumber'], '', 64)}")

    temp_status = sanitize_text(ctl.get("temperatureStatus"), "", 64)
    if temp_status:
        t_state = evaluate_hw_status(temp_status)
        state = State.worst(state, t_state)
        summary_parts.append(f"Temp status: {temp_status}")
        details_lines.append(f"Temperature Status: {temp_status}")
    if ctl.get("temperature") is not None:
        details_lines.append(f"Temperature Reading: {sanitize_text(ctl['temperature'], '', 16)} °C")

    # Evaluate embedded sub-boards (CHB / DKB / LANB) attached to this controller
    bad_boards: list[str] = []
    for board_key, label in (("chbs", "CHB"), ("dkbs", "DKB"), ("lanbs", "LANB")):
        for idx, board in enumerate(ensure_dict_list(ctl.get(board_key)), start=1):
            b_status = sanitize_text(board.get("status"), "Unknown", 64)
            if is_not_installed(b_status):
                continue
            b_id = sanitize_text(
                board.get("location")
                or board.get("chbId")
                or board.get("dkbId")
                or board.get("lanbId"),
                f"{label}-{idx}",
                48,
            )
            b_type = sanitize_text(board.get("type"), label, 64)
            b_state = evaluate_hw_status(b_status)
            state = State.worst(state, b_state)
            details_lines.append(f"Sub-Board {b_id} ({b_type}): {b_status}")
            if b_state != State.OK:
                bad_boards.append(f"{b_id}={b_status}")

    if bad_boards:
        summary_parts.append(f"Sub-board issues: {', '.join(bad_boards)}")

    yield Result(
        state=state,
        summary=", ".join(summary_parts),
        details="\n".join(details_lines),
    )


check_plugin_hitachi_vsp_rest_controllers = CheckPlugin(
    name="hitachi_vsp_rest_controllers",
    sections=["hitachi_vsp_rest_components"],
    service_name="Controller %s",
    discovery_function=discover_controllers,
    discovery_ruleset_name="hitachi_vsp_rest_hardware_discovery",
    discovery_default_parameters=dict(HARDWARE_DISCOVERY_DEFAULTS),
    check_function=check_controllers,
)


# ======================================================================
# 2. Power Supply Units (PSUs)
# ======================================================================
def discover_psus(
    params: Mapping[str, Any],
    section: dict[str, dict[str, dict[str, Any]]],
) -> DiscoveryResult:
    yield from _discover_category("psus", params, section)


def check_psus(
    item: str,
    section: dict[str, dict[str, dict[str, Any]]],
) -> CheckResult:
    psu = section.get("psus", {}).get(item)
    if not psu:
        return

    raw_status = sanitize_text(psu.get("status"), "Unknown", 64)
    state = evaluate_hw_status(raw_status)
    summary_parts = [f"Status: {raw_status}"]

    input_status = sanitize_text(psu.get("inputPowerStatus"), "", 64)
    if input_status:
        state = State.worst(state, evaluate_hw_status(input_status))
        summary_parts.append(f"Input power: {input_status}")

    details_lines = [
        f"Location: {item}",
        f"Type: {sanitize_text(psu.get('type'), 'Power Supply Unit', 80)}",
        f"Status: {raw_status}",
    ]
    if input_status:
        details_lines.append(f"Input Power Status: {input_status}")
    if psu.get("parentLocation"):
        details_lines.append(f"Enclosure: {sanitize_text(psu['parentLocation'], '', 64)}")
    if psu.get("partNumber"):
        details_lines.append(f"Part Number: {sanitize_text(psu['partNumber'], '', 64)}")
    if psu.get("serialNumber"):
        details_lines.append(f"Serial Number: {sanitize_text(psu['serialNumber'], '', 64)}")

    yield Result(
        state=state,
        summary=", ".join(summary_parts),
        details="\n".join(details_lines),
    )


check_plugin_hitachi_vsp_rest_psus = CheckPlugin(
    name="hitachi_vsp_rest_psus",
    sections=["hitachi_vsp_rest_components"],
    service_name="PSU %s",
    discovery_function=discover_psus,
    discovery_ruleset_name="hitachi_vsp_rest_hardware_discovery",
    discovery_default_parameters=dict(HARDWARE_DISCOVERY_DEFAULTS),
    check_function=check_psus,
)


# ======================================================================
# 3. Cooling Fans
# ======================================================================
def discover_fans(
    params: Mapping[str, Any],
    section: dict[str, dict[str, dict[str, Any]]],
) -> DiscoveryResult:
    yield from _discover_category("fans", params, section)


def check_fans(
    item: str,
    section: dict[str, dict[str, dict[str, Any]]],
) -> CheckResult:
    fan = section.get("fans", {}).get(item)
    if not fan:
        return

    raw_status = sanitize_text(fan.get("status"), "Unknown", 64)
    state = evaluate_hw_status(raw_status)

    details_lines = [
        f"Location: {item}",
        f"Type: {sanitize_text(fan.get('type'), 'Fan Module', 80)}",
        f"Status: {raw_status}",
    ]
    if fan.get("parentLocation"):
        details_lines.append(f"Enclosure: {sanitize_text(fan['parentLocation'], '', 64)}")
    if fan.get("partNumber"):
        details_lines.append(f"Part Number: {sanitize_text(fan['partNumber'], '', 64)}")

    yield Result(
        state=state,
        summary=f"Status: {raw_status}",
        details="\n".join(details_lines),
    )


check_plugin_hitachi_vsp_rest_fans = CheckPlugin(
    name="hitachi_vsp_rest_fans",
    sections=["hitachi_vsp_rest_components"],
    service_name="Fan %s",
    discovery_function=discover_fans,
    discovery_ruleset_name="hitachi_vsp_rest_hardware_discovery",
    discovery_default_parameters=dict(HARDWARE_DISCOVERY_DEFAULTS),
    check_function=check_fans,
)


# ======================================================================
# 4. Cache Backup Modules & Batteries (BKMF / CFM)
# ======================================================================
def discover_bkmfs(
    params: Mapping[str, Any],
    section: dict[str, dict[str, dict[str, Any]]],
) -> DiscoveryResult:
    yield from _discover_category("bkmfs", params, section)


def check_bkmfs(
    item: str,
    section: dict[str, dict[str, dict[str, Any]]],
) -> CheckResult:
    bkmf = section.get("bkmfs", {}).get(item)
    if not bkmf:
        return

    raw_status = sanitize_text(bkmf.get("status"), "Unknown", 64)
    state = evaluate_hw_status(raw_status)
    summary_parts = [f"Status: {raw_status}"]

    details_lines = [
        f"Location: {item}",
        f"Type: {sanitize_text(bkmf.get('type'), 'Cache Backup Module', 80)}",
        f"Status: {raw_status}",
    ]
    if bkmf.get("parentLocation"):
        details_lines.append(f"Enclosure: {sanitize_text(bkmf['parentLocation'], '', 64)}")

    bat_status = sanitize_text(bkmf.get("batteryStatus"), "", 64)
    if bat_status:
        state = State.worst(state, evaluate_hw_status(bat_status))
        summary_parts.append(f"Battery: {bat_status}")
        details_lines.append(f"Battery Status: {bat_status}")

    if bkmf.get("aclfInstalled") is not None:
        details_lines.append(f"Cache Flash (ACLF) Installed: {sanitize_text(bkmf['aclfInstalled'], '', 16)}")

    bad_bats: list[str] = []
    for idx, bat in enumerate(ensure_dict_list(bkmf.get("batteries")), start=1):
        sub_status = sanitize_text(bat.get("status"), "Unknown", 64)
        if is_not_installed(sub_status):
            continue
        sub_loc = sanitize_text(bat.get("location"), f"BAT-{idx}", 48)
        sub_life = bat.get("life")
        sub_state = evaluate_hw_status(sub_status)
        state = State.worst(state, sub_state)
        life_txt = f" (life: {sanitize_text(sub_life, '', 16)}%)" if sub_life is not None else ""
        details_lines.append(f"Battery Pack {sub_loc}: {sub_status}{life_txt}")
        if sub_state != State.OK:
            bad_bats.append(f"{sub_loc}={sub_status}")

    if bad_bats:
        summary_parts.append(f"Battery issues: {', '.join(bad_bats)}")

    yield Result(
        state=state,
        summary=", ".join(summary_parts),
        details="\n".join(details_lines),
    )


check_plugin_hitachi_vsp_rest_bkmfs = CheckPlugin(
    name="hitachi_vsp_rest_bkmfs",
    sections=["hitachi_vsp_rest_components"],
    service_name="Backup Module %s",
    discovery_function=discover_bkmfs,
    discovery_ruleset_name="hitachi_vsp_rest_hardware_discovery",
    discovery_default_parameters=dict(HARDWARE_DISCOVERY_DEFAULTS),
    check_function=check_bkmfs,
)


# ======================================================================
# 5. Controller Chassis & Drive Boxes (CBX / DKU / ENC)
# ======================================================================
def discover_boxes(
    params: Mapping[str, Any],
    section: dict[str, dict[str, dict[str, Any]]],
) -> DiscoveryResult:
    yield from _discover_category("boxes", params, section)


def check_boxes(
    item: str,
    section: dict[str, dict[str, dict[str, Any]]],
) -> CheckResult:
    box = section.get("boxes", {}).get(item)
    if not box:
        return

    raw_status = sanitize_text(box.get("status"), "Unknown", 64)
    state = evaluate_hw_status(raw_status)
    box_type = sanitize_text(box.get("boxType") or box.get("type"), "Drive Box", 80)

    summary = f"{box_type}, Status: {raw_status}"
    details_lines = [
        f"Location: {item}",
        f"Type: {box_type}",
        f"Status: {raw_status}",
    ]
    if box.get("drivesCount") is not None:
        details_lines.append(f"Drives Count: {sanitize_text(box['drivesCount'], '', 16)}")
    if box.get("partNumber"):
        details_lines.append(f"Part Number: {sanitize_text(box['partNumber'], '', 64)}")
    if box.get("serialNumber"):
        details_lines.append(f"Serial Number: {sanitize_text(box['serialNumber'], '', 64)}")

    yield Result(
        state=state,
        summary=summary,
        details="\n".join(details_lines),
    )


check_plugin_hitachi_vsp_rest_boxes = CheckPlugin(
    name="hitachi_vsp_rest_boxes",
    sections=["hitachi_vsp_rest_components"],
    service_name="Drive Box %s",
    discovery_function=discover_boxes,
    discovery_ruleset_name="hitachi_vsp_rest_hardware_discovery",
    discovery_default_parameters=dict(HARDWARE_DISCOVERY_DEFAULTS),
    check_function=check_boxes,
)
