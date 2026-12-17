# Copyright (C) 2026 DerKarol
# SPDX-License-Identifier: GPL-2.0-or-later
"""Optional FC / Host Port and per-Host Login check plugins for Hitachi VSP REST API."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    Metric,
    Result,
    Service,
    State,
)

from cmk_addons.plugins.hitachi_vsp_rest.agent_based.common import (
    ensure_dict_list,
    evaluate_hw_status,
    extract_login_identifier,
    format_host_group,
    parse_json_section,
    safe_bool,
    sanitize_text,
)

PORT_DISCOVERY_DEFAULTS: dict[str, Any] = {
    "discover_ports": True,
    "port_types": ["FIBRE", "ISCSI", "NVME_TCP"],
    "discover_host_logins": False,
    "discover_offline_host_logins": False,
}


def _login_label(port_id: str, login: dict[str, Any]) -> str:
    ident = extract_login_identifier(login)
    nick = sanitize_text(login.get("wwnNickName"), "", 64)
    if nick and nick != "-":
        return f"{port_id} {nick} ({ident})" if ident else f"{port_id} {nick}"
    return f"{port_id} {ident}" if ident else port_id


def parse_ports(string_table: Any) -> dict[str, dict[str, Any]]:
    raw = ensure_dict_list(parse_json_section(string_table))
    if not raw:
        return {}
    parsed: dict[str, dict[str, Any]] = {}
    for idx, entry in enumerate(raw, start=1):
        port_id = sanitize_text(entry.get("portId") or entry.get("id"), f"PORT-{idx}", 48)
        parsed[port_id] = entry
    return parsed


agent_section_hitachi_vsp_rest_ports = AgentSection(
    name="hitachi_vsp_rest_ports",
    parse_function=parse_ports,
)


# ======================================================================
# 1. FC / Host Port Check ("FC Port <portId>")
# ======================================================================
def discover_ports(
    params: Mapping[str, Any],
    section: dict[str, dict[str, Any]],
) -> DiscoveryResult:
    if not params.get("discover_ports", True):
        return
    allowed_types = {str(t).strip().upper() for t in (params.get("port_types") or []) if str(t).strip()}
    for port_id, port in section.items():
        ptype = sanitize_text(port.get("portType"), "FIBRE", 32).upper()
        if allowed_types and ptype not in allowed_types:
            continue
        logins = ensure_dict_list(port.get("logins"))
        logged_in_count = sum(1 for lg in logins if safe_bool(lg.get("isLoggedIn"), False))
        yield Service(
            item=port_id,
            parameters={"expected_logged_in": logged_in_count},
        )


def check_ports(
    item: str,
    params: Mapping[str, Any],
    section: dict[str, dict[str, Any]],
) -> CheckResult:
    port = section.get(item)
    if not port:
        return

    ptype = sanitize_text(port.get("portType"), "FIBRE", 32)
    speed = sanitize_text(port.get("portSpeed"), "n/a", 24)
    wwn = sanitize_text(port.get("wwn"), "", 48)
    raw_attrs = port.get("portAttributes")
    if isinstance(raw_attrs, list):
        attrs = ", ".join(s for a in raw_attrs if (s := sanitize_text(a, "", 24)))
    else:
        attrs = sanitize_text(raw_attrs, "", 64)

    has_logins_field = "logins" in port
    logins = ensure_dict_list(port.get("logins"))
    logged_in = [lg for lg in logins if safe_bool(lg.get("isLoggedIn"), False)]
    logged_out = [lg for lg in logins if not safe_bool(lg.get("isLoggedIn"), False)]

    state = State.OK
    summary_parts = [f"Type: {ptype}", f"Speed: {speed}"]
    if attrs:
        summary_parts.append(f"Attrs: {attrs}")

    raw_status = sanitize_text(port.get("status"), "", 48)
    if raw_status:
        state = State.worst(state, evaluate_hw_status(raw_status))
        summary_parts.insert(0, f"Status: {raw_status}")

    if has_logins_field:
        summary_parts.append(f"Logged-in hosts: {len(logged_in)}/{len(logins)}")

    details_lines = [
        f"Port ID: {item}",
        f"Type: {ptype}",
        f"Speed: {speed}",
    ]
    if raw_status:
        details_lines.append(f"Status: {raw_status}")
    if wwn:
        details_lines.append(f"WWN: {wwn}")
    if attrs:
        details_lines.append(f"Attributes: {attrs}")
    if port.get("fabricMode") is not None:
        details_lines.append(f"Fabric Mode: {safe_bool(port['fabricMode'])}")
    if port.get("portConnection"):
        details_lines.append(f"Connection: {sanitize_text(port['portConnection'], '', 32)}")
    if port.get("loopId"):
        details_lines.append(f"Loop ID: {sanitize_text(port['loopId'], '', 16)}")

    if has_logins_field:
        details_lines.append(f"Logged-in Initiators: {len(logged_in)} / {len(logins)} registered")
        for lg in logged_in[:30]:
            ident = extract_login_identifier(lg) or "unknown"
            nick = sanitize_text(lg.get("wwnNickName"), "-", 64)
            hg = format_host_group(lg)
            mode = sanitize_text(lg.get("hostMode"), "", 32)
            mode_txt = f", Mode: {mode}" if mode and mode != "-" else ""
            details_lines.append(f"  [ONLINE] {ident} (Nickname: {nick}, HostGroup: {hg}{mode_txt})")
        if len(logged_in) > 30:
            details_lines.append(f"  ... and {len(logged_in) - 30} more online initiator(s)")
        for lg in logged_out[:30]:
            ident = extract_login_identifier(lg) or "unknown"
            nick = sanitize_text(lg.get("wwnNickName"), "-", 64)
            hg = format_host_group(lg)
            mode = sanitize_text(lg.get("hostMode"), "", 32)
            mode_txt = f", Mode: {mode}" if mode and mode != "-" else ""
            details_lines.append(f"  [OFFLINE] {ident} (Nickname: {nick}, HostGroup: {hg}{mode_txt})")
        if len(logged_out) > 30:
            details_lines.append(f"  ... and {len(logged_out) - 30} more offline initiator(s)")

    yield Result(
        state=state,
        summary=", ".join(summary_parts),
        details="\n".join(details_lines),
    )

    if has_logins_field:
        yield Metric("hitachi_vsp_rest_port_logins", len(logged_in), boundaries=(0, None))
        expected = int(params.get("expected_logged_in", 0))
        if expected > 0 and len(logged_in) == 0:
            yield Result(
                state=State(int(params.get("state_all_logins_lost", 1))),
                summary=f"All host logins lost (0/{expected} expected online)",
            )
        elif expected > 0 and len(logged_in) < expected:
            partial_state = State(int(params.get("state_partial_login_loss", 0)))
            if partial_state != State.OK:
                yield Result(
                    state=partial_state,
                    summary=f"Active host logins decreased ({len(logged_in)} < {expected} expected)",
                )


check_plugin_hitachi_vsp_rest_ports = CheckPlugin(
    name="hitachi_vsp_rest_ports",
    sections=["hitachi_vsp_rest_ports"],
    service_name="FC Port %s",
    discovery_function=discover_ports,
    discovery_ruleset_name="hitachi_vsp_rest_port_discovery",
    discovery_default_parameters=dict(PORT_DISCOVERY_DEFAULTS),
    check_function=check_ports,
    check_ruleset_name="hitachi_vsp_rest_ports",
    check_default_parameters={
        "expected_logged_in": 0,
        "state_all_logins_lost": 1,
        "state_partial_login_loss": 0,
    },
)


# ======================================================================
# 2. Optional Per-Host Login Check ("Storage Host Login <port> <host>")
#    Disabled by default — opt-in via discovery rule!
# ======================================================================
def _iter_host_logins(section: dict[str, dict[str, Any]]) -> list[tuple[str, str, dict[str, Any]]]:
    entries: list[tuple[str, str, dict[str, Any]]] = []
    seen: set[str] = set()
    for port_id, port in section.items():
        for lg in ensure_dict_list(port.get("logins")):
            ident = extract_login_identifier(lg)
            if not ident:
                continue
            item = _login_label(port_id, lg)
            if item in seen:
                continue
            seen.add(item)
            entries.append((item, port_id, lg))
    return entries


def discover_host_logins(
    params: Mapping[str, Any],
    section: dict[str, dict[str, Any]],
) -> DiscoveryResult:
    if not params.get("discover_host_logins", False):
        return
    include_offline = bool(params.get("discover_offline_host_logins", False))
    for item, _port_id, lg in _iter_host_logins(section):
        if not include_offline and not safe_bool(lg.get("isLoggedIn"), False):
            continue
        yield Service(item=item)


def check_host_logins(
    item: str,
    params: Mapping[str, Any],
    section: dict[str, dict[str, Any]],
) -> CheckResult:
    matched: tuple[str, dict[str, Any]] | None = None

    # Fast O(1) lookup by leading port ID prefix (avoids O(M^2) full scans on large fabrics)
    prefix_port = item.split(" ", 1)[0]
    if prefix_port in section:
        port_entry = section[prefix_port]
        if "logins" not in port_entry:
            yield Result(
                state=State.UNKNOWN,
                summary=(
                    f"Port login data not available for {prefix_port} "
                    "(enable 'Fetch per-port host login status' or /ports?detailInfoType=logins timed out)"
                ),
            )
            return
        for lg in ensure_dict_list(port_entry.get("logins")):
            if extract_login_identifier(lg) and _login_label(prefix_port, lg) == item:
                matched = (prefix_port, lg)
                break

    # Fallback scan only if portId itself contained whitespace
    if matched is None:
        if not any("logins" in p for p in section.values()):
            yield Result(
                state=State.UNKNOWN,
                summary=(
                    "Port login data not available "
                    "(enable 'Fetch per-port host login status' or /ports?detailInfoType=logins timed out)"
                ),
            )
            return
        for candidate_item, port_id, lg in _iter_host_logins(section):
            if candidate_item == item:
                matched = (port_id, lg)
                break

    if matched is None:
        yield Result(
            state=State(int(params.get("state_logged_out", 2))),
            summary="Host initiator is no longer registered/visible on storage port",
        )
        return

    port_id, lg = matched
    online = safe_bool(lg.get("isLoggedIn"), False)
    ident = extract_login_identifier(lg) or "n/a"
    nick = sanitize_text(lg.get("wwnNickName"), "-", 64)
    hg = format_host_group(lg)
    hg_mode = sanitize_text(lg.get("hostMode"), "", 32)

    detail_rows = [
        f"Storage Port: {port_id}",
        f"Initiator WWN / Name: {ident}",
        f"Nickname: {nick}",
        f"Host Group: {hg}",
    ]
    if hg_mode and hg_mode != "-":
        detail_rows.append(f"Host Mode: {hg_mode}")
    detail_rows.append(f"Logged In: {'Yes' if online else 'No'}")
    details = "\n".join(detail_rows)
    if online:
        yield Result(
            state=State.OK,
            summary=f"Online on {port_id} (HostGroup: {hg})",
            details=details,
        )
    else:
        yield Result(
            state=State(int(params.get("state_logged_out", 2))),
            summary=f"Offline / logged out on {port_id} (HostGroup: {hg})",
            details=details,
        )


check_plugin_hitachi_vsp_rest_host_logins = CheckPlugin(
    name="hitachi_vsp_rest_host_logins",
    sections=["hitachi_vsp_rest_ports"],
    service_name="Storage Host Login %s",
    discovery_function=discover_host_logins,
    discovery_ruleset_name="hitachi_vsp_rest_port_discovery",
    discovery_default_parameters=dict(PORT_DISCOVERY_DEFAULTS),
    check_function=check_host_logins,
    check_ruleset_name="hitachi_vsp_rest_host_logins",
    check_default_parameters={
        "state_logged_out": 2,
    },
)
