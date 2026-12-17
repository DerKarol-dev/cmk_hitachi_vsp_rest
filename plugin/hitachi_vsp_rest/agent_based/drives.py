# Copyright (C) 2026 DerKarol
# SPDX-License-Identifier: GPL-2.0-or-later
"""Physical Drives check plugins for Hitachi VSP REST API (summary and optional per-drive mode)."""

from __future__ import annotations

import re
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
    DRIVE_DISCOVERY_DEFAULTS,
    ensure_dict_list,
    parse_json_section,
    sanitize_text,
)


MAX_DEGRADED_DETAILS = 100
_NATURAL_SPLIT_RE = re.compile(r"(\d+)")

_DRIVE_STATUS_MAP: dict[str, tuple[State, str]] = {
    "NML": (State.OK, "Normal"),
    "NORMAL": (State.OK, "Normal"),
    "WAR": (State.WARN, "Warning (partially blocked)"),
    "CPY": (State.WARN, "Copying / Rebuild in progress"),
    "CPI": (State.WARN, "Copy incomplete"),
    "RSV": (State.WARN, "Spare drive reserved / unavailable"),
    "FAI": (State.CRIT, "Failed"),
    "BLK": (State.CRIT, "Blocked"),
    "UNK": (State.UNKNOWN, "Unknown"),
    "UNKNOWN": (State.UNKNOWN, "Unknown"),
}


def _natural_slot_key(loc: str) -> tuple[tuple[int, int | str], ...]:
    """Sort drive locations naturally (e.g. '0-3' before '0-20')."""
    parts = _NATURAL_SPLIT_RE.split(loc)
    return tuple((0, int(p)) if p.isdigit() else (1, p.lower()) for p in parts if p)


def _eval_drive_status(raw_status: Any) -> tuple[State, str, str]:
    code = sanitize_text(raw_status, "UNK", 24).upper()
    if code in _DRIVE_STATUS_MAP:
        st, desc = _DRIVE_STATUS_MAP[code]
        return st, code, desc
    return State.WARN, code, f"Status {code}"


def parse_drives(string_table: Any) -> dict[str, dict[str, Any]]:
    raw = ensure_dict_list(parse_json_section(string_table))
    if not raw:
        return {}
    parsed: dict[str, dict[str, Any]] = {}
    for idx, drv in enumerate(raw, start=1):
        loc = sanitize_text(drv.get("driveLocationId"), f"drive-{idx}", 32)
        parsed[loc] = drv
    return parsed


agent_section_hitachi_vsp_rest_drives = AgentSection(
    name="hitachi_vsp_rest_drives",
    parse_function=parse_drives,
)


# ======================================================================
# 1. Summary Check ("Drives") — Default Mode
# ======================================================================
def discover_drives_summary(
    params: Mapping[str, Any],
    section: dict[str, dict[str, Any]],
) -> DiscoveryResult:
    if section and params.get("drive_mode", "summary") == "summary":
        yield Service()


def check_drives_summary(
    params: Mapping[str, Any],
    section: dict[str, dict[str, Any]],
) -> CheckResult:
    if not section:
        return

    total = len(section)
    healthy = 0
    healthy_spares = 0
    total_spares = 0
    usage_counts: dict[str, int] = {}
    degraded_entries: list[tuple[State, str, str, dict[str, Any]]] = []

    for loc, drv in section.items():
        usage = sanitize_text(drv.get("usageType"), "UNKNOWN", 24).upper()
        usage_counts[usage] = usage_counts.get(usage, 0) + 1
        if usage == "SPARE":
            total_spares += 1

        st, code, desc = _eval_drive_status(drv.get("status"))
        if st == State.OK:
            healthy += 1
            if usage == "SPARE":
                healthy_spares += 1
        else:
            degraded_entries.append((st, loc, f"{code} ({desc})", drv))

    overall_state = State.OK
    summary_parts = [
        f"Total: {total} ({healthy} NML, {usage_counts.get('DATA', 0)} DATA, "
        f"{healthy_spares}/{total_spares} SPARE NML, {usage_counts.get('FREE', 0)} FREE)"
    ]

    if degraded_entries:
        # Prioritize CRIT failures ahead of WARN, then natural slot order ('0-3' before '0-20')
        severity_rank = {State.CRIT: 0, State.WARN: 1, State.UNKNOWN: 2, State.OK: 3}
        degraded_entries.sort(key=lambda entry: (severity_rank.get(entry[0], 9), _natural_slot_key(entry[1])))
        overall_state = State.worst(*(entry[0] for entry in degraded_entries))
        issue_brief = ", ".join(f"{loc}={code}" for _, loc, code, _ in degraded_entries[:5])
        if len(degraded_entries) > 5:
            issue_brief += f" (+{len(degraded_entries) - 5} more)"
        summary_parts.append(f"Issues ({len(degraded_entries)}): {issue_brief}")

    details_lines = [
        f"Total physical drives: {total}",
        f"Healthy (NML): {healthy}",
        f"DATA: {usage_counts.get('DATA', 0)}, SPARE: {healthy_spares}/{total_spares} NML, FREE: {usage_counts.get('FREE', 0)}",
    ]
    if degraded_entries:
        details_lines.append("")
        details_lines.append("Affected Drives:")
        for st, loc, desc, drv in degraded_entries[:MAX_DEGRADED_DETAILS]:
            pg = sanitize_text(drv.get("parityGroupId"), "-", 32)
            dtype = sanitize_text(drv.get("driveType") or drv.get("driveTypeName"), "n/a", 64)
            usage = sanitize_text(drv.get("usageType"), "n/a", 24)
            details_lines.append(
                f"  [{st.name}] Slot {loc}: {desc} | Usage: {usage} | PG: {pg} | Type: {dtype}"
            )
        if len(degraded_entries) > MAX_DEGRADED_DETAILS:
            details_lines.append(
                f"  ... and {len(degraded_entries) - MAX_DEGRADED_DETAILS} more affected drive(s)"
            )

    yield Result(
        state=overall_state,
        summary="; ".join(summary_parts),
        details="\n".join(details_lines),
    )

    # Check hot-spare floor only when explicitly configured (> 0)
    crit_spares = int(params.get("min_healthy_spares_crit", 0))
    warn_spares = int(params.get("min_healthy_spares_warn", 0))
    if crit_spares > 0 and healthy_spares < crit_spares:
        yield Result(
            state=State.CRIT,
            summary=f"Healthy hot-spares below critical minimum ({healthy_spares} < {crit_spares})",
        )
    elif warn_spares > 0 and healthy_spares < warn_spares:
        yield Result(
            state=State.WARN,
            summary=f"Healthy hot-spares below warning minimum ({healthy_spares} < {warn_spares})",
        )


check_plugin_hitachi_vsp_rest_drives_summary = CheckPlugin(
    name="hitachi_vsp_rest_drives_summary",
    sections=["hitachi_vsp_rest_drives"],
    service_name="Drives",
    discovery_function=discover_drives_summary,
    discovery_ruleset_name="hitachi_vsp_rest_drive_discovery",
    discovery_default_parameters=dict(DRIVE_DISCOVERY_DEFAULTS),
    check_function=check_drives_summary,
    check_ruleset_name="hitachi_vsp_rest_drives",
    check_default_parameters={
        "min_healthy_spares_warn": 0,
        "min_healthy_spares_crit": 0,
    },
)


# ======================================================================
# 2. Optional Per-Drive Check ("Drive <location>")
# ======================================================================
def discover_drives_individual(
    params: Mapping[str, Any],
    section: dict[str, dict[str, Any]],
) -> DiscoveryResult:
    if params.get("drive_mode", "summary") != "individual":
        return
    for loc in section:
        yield Service(item=loc)


def check_drives_individual(
    item: str,
    section: dict[str, dict[str, Any]],
) -> CheckResult:
    drv = section.get(item)
    if not drv:
        return

    st, code, desc = _eval_drive_status(drv.get("status"))
    usage = sanitize_text(drv.get("usageType"), "n/a", 24)
    dtype = sanitize_text(drv.get("driveTypeName") or drv.get("driveMediaType"), "Drive", 48)
    model = sanitize_text(drv.get("driveType"), "n/a", 64)
    pg = sanitize_text(drv.get("parityGroupId"), "-", 32)
    cap = drv.get("totalCapacity")

    summary = f"Status: {code} ({desc}), Usage: {usage}, Type: {dtype}"
    if pg != "-":
        summary += f", PG: {pg}"

    details_lines = [
        f"Drive Location: {item}",
        f"Status: {code} ({desc})",
        f"Usage: {usage}",
        f"Media Type: {dtype}",
        f"Model Code: {model}",
        f"Parity Group: {pg}",
    ]
    cap_clean = sanitize_text(cap, "", 24)
    if cap_clean and cap_clean != "-":
        details_lines.append(f"Capacity: {cap_clean} GB")
    speed_clean = sanitize_text(drv.get("driveSpeed"), "", 24)
    if speed_clean and speed_clean not in ("-", "0"):
        details_lines.append(f"Speed: {speed_clean} RPM")
    if drv.get("serialNumber"):
        details_lines.append(f"Serial Number: {sanitize_text(drv['serialNumber'], '', 64)}")
    if drv.get("firmwareRevision"):
        details_lines.append(f"Firmware: {sanitize_text(drv['firmwareRevision'], '', 32)}")

    yield Result(state=st, summary=summary, details="\n".join(details_lines))


check_plugin_hitachi_vsp_rest_drives_individual = CheckPlugin(
    name="hitachi_vsp_rest_drives_individual",
    sections=["hitachi_vsp_rest_drives"],
    service_name="Drive %s",
    discovery_function=discover_drives_individual,
    discovery_ruleset_name="hitachi_vsp_rest_drive_discovery",
    discovery_default_parameters=dict(DRIVE_DISCOVERY_DEFAULTS),
    check_function=check_drives_individual,
)
