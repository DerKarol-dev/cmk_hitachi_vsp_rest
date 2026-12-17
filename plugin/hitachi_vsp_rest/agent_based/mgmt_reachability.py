# Copyright (C) 2026 DerKarol
# SPDX-License-Identifier: GPL-2.0-or-later
"""Optional Management Controller / SVP TCP Reachability check plugin for Hitachi VSP REST API."""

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
    parse_json_section,
    safe_bool,
    safe_float,
    safe_int,
    sanitize_text,
)


def parse_mgmt_reachability(string_table: Any) -> dict[str, dict[str, Any]]:
    raw = ensure_dict_list(parse_json_section(string_table))
    if not raw:
        return {}
    parsed: dict[str, dict[str, Any]] = {}
    for entry in raw:
        target = sanitize_text(entry.get("target"), "", 32).upper()
        if target:
            parsed[target] = entry
    return parsed


agent_section_hitachi_vsp_rest_mgmt_reachability = AgentSection(
    name="hitachi_vsp_rest_mgmt_reachability",
    parse_function=parse_mgmt_reachability,
)


def discover_mgmt_reachability(section: dict[str, dict[str, Any]]) -> DiscoveryResult:
    for target in section:
        yield Service(item=target)


def check_mgmt_reachability(
    item: str,
    params: Mapping[str, Any],
    section: dict[str, dict[str, Any]],
) -> CheckResult:
    entry = section.get(item)
    if not entry:
        return

    addr = sanitize_text(entry.get("address"), "n/a", 128)
    port = safe_int(entry.get("port")) or 443
    source = sanitize_text(entry.get("source"), "api", 32)
    reachable = safe_bool(entry.get("reachable"), False)
    latency_ms = safe_float(entry.get("latency_ms"))
    error = sanitize_text(entry.get("error"), "", 160)

    details_lines = [
        f"Target: {item}",
        f"Address: {addr}",
        f"TCP Port: {port}",
        f"Address Source: {source}",
        f"Reachable: {'Yes' if reachable else 'No'}",
    ]
    if latency_ms is not None:
        details_lines.append(f"TCP Connect Latency: {latency_ms:.2f} ms")
    if error:
        details_lines.append(f"Error: {error}")

    if reachable:
        lat_txt = f" ({latency_ms:.1f} ms)" if latency_ms is not None else ""
        yield Result(
            state=State.OK,
            summary=f"TCP {addr}:{port} reachable{lat_txt}",
            details="\n".join(details_lines),
        )
        if latency_ms is not None:
            yield Metric(
                "hitachi_vsp_rest_mgmt_tcp_latency",
                latency_ms / 1000.0,
                boundaries=(0.0, None),
            )
    else:
        err_suffix = f" ({error})" if error else ""
        yield Result(
            state=State(int(params.get("state_unreachable", 2))),
            summary=f"TCP {addr}:{port} unreachable{err_suffix}",
            details="\n".join(details_lines),
        )


check_plugin_hitachi_vsp_rest_mgmt_reachability = CheckPlugin(
    name="hitachi_vsp_rest_mgmt_reachability",
    sections=["hitachi_vsp_rest_mgmt_reachability"],
    service_name="Management Reachability %s",
    discovery_function=discover_mgmt_reachability,
    check_function=check_mgmt_reachability,
    check_ruleset_name="hitachi_vsp_rest_mgmt_reachability",
    check_default_parameters={
        "state_unreachable": 2,
    },
)
