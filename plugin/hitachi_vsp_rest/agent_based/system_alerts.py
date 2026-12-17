# Copyright (C) 2026 DerKarol
# SPDX-License-Identifier: GPL-2.0-or-later
"""Storage System and SIM Alerts check plugins for Hitachi VSP REST API."""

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
    normalize_ignore_codes,
    normalize_ref_code,
    parse_json_dict_section,
    ref_code_matches_ignore,
    safe_bool,
    safe_float,
    sanitize_text,
)


# ======================================================================
# 1. Storage System (Model, Serial, Microcode, CTL1 -> CTL2 Failover)
# ======================================================================
def parse_system(string_table: Any) -> dict[str, Any]:
    return parse_json_dict_section(string_table)


agent_section_hitachi_vsp_rest_system = AgentSection(
    name="hitachi_vsp_rest_system",
    parse_function=parse_system,
)


def discover_system(section: dict[str, Any]) -> DiscoveryResult:
    if section:
        yield Service()


def check_system(params: Mapping[str, Any], section: dict[str, Any]) -> CheckResult:
    if not section:
        return

    model = sanitize_text(section.get("model"), "Hitachi VSP", 80)
    serial = sanitize_text(section.get("serialNumber"), "n/a", 64)
    dev_id = sanitize_text(section.get("storageDeviceId"), "n/a", 64)
    microcode = sanitize_text(section.get("dkcMicroVersion"), "n/a", 64)
    connected = sanitize_text(section.get("connectedHost"), "n/a", 128)
    api_mode = sanitize_text(section.get("apiMode"), "classic", 32)
    failover = safe_bool(section.get("failoverActive"), False)
    primary_err = sanitize_text(section.get("primaryError"), "", 200)

    api_label = "VSP One Simple (/simple/v1)" if api_mode == "vsp_one_simple" else "Platform REST (/v1)"
    details_lines = [
        f"Model: {model}",
        f"Serial Number: {serial}",
        f"Storage Device ID: {dev_id}",
        f"DKC Microcode: {microcode}",
        f"Connected Endpoint: {connected}",
        f"REST API Mode: {api_label}",
    ]
    if section.get("ip"):
        details_lines.append(f"Management / Cluster IP: {sanitize_text(section['ip'], '', 64)}")
    if section.get("ctlLocation"):
        details_lines.append(f"Active Controller (GUM): {sanitize_text(section['ctlLocation'], '', 32)}")
    if section.get("ctl1Ip"):
        details_lines.append(f"CTL1 IP: {sanitize_text(section['ctl1Ip'], '', 64)}")
    if section.get("ctl2Ip"):
        details_lines.append(f"CTL2 IP: {sanitize_text(section['ctl2Ip'], '', 64)}")
    if section.get("svpIp"):
        details_lines.append(f"SVP IP: {sanitize_text(section['svpIp'], '', 64)}")
    power_w = safe_float(section.get("powerConsumption"))
    if power_w is not None and power_w < 0.0:
        power_w = None
    if power_w is not None:
        details_lines.append(f"System Power Consumption: {power_w:.0f} W")
    if section.get("upsMode"):
        details_lines.append(f"UPS Mode: {sanitize_text(section['upsMode'], '', 64)}")
    if failover and primary_err:
        details_lines.append(f"Primary Controller Error: {primary_err}")

    health_items = ensure_dict_list(section.get("healthStatuses"))
    health_issues: list[tuple[State, str]] = []
    for h_entry in health_items:
        h_obj = sanitize_text(h_entry.get("object"), "", 64)
        h_status = sanitize_text(h_entry.get("status"), "", 64)
        if not h_obj or not h_status:
            continue
        details_lines.append(f"Health ({h_obj}): {h_status}")
        h_state = evaluate_hw_status(h_status)
        if h_state != State.OK:
            health_issues.append((h_state, f"{h_obj}={h_status}"))

    summary_txt = f"{model}, S/N: {serial}, Microcode: {microcode}, Endpoint: {connected}"
    if power_w is not None:
        summary_txt += f", Power: {power_w:.0f} W"

    yield Result(
        state=State.OK,
        summary=summary_txt,
        details="\n".join(details_lines),
    )
    if power_w is not None:
        yield Metric("hitachi_vsp_rest_power_consumption", power_w, boundaries=(0.0, None))

    if health_issues:
        worst_health = State.worst(*(st for st, _ in health_issues))
        yield Result(
            state=worst_health,
            summary=f"VSP One health status issues: {', '.join(txt for _, txt in health_issues)}",
        )

    if failover:
        failover_state = State(int(params.get("state_failover", 1)))
        yield Result(
            state=failover_state,
            summary=f"Failover active on secondary controller ({connected})",
        )


check_plugin_hitachi_vsp_rest_system = CheckPlugin(
    name="hitachi_vsp_rest_system",
    service_name="Storage System",
    discovery_function=discover_system,
    check_function=check_system,
    check_ruleset_name="hitachi_vsp_rest_system",
    check_default_parameters={"state_failover": 1},
)


# ======================================================================
# 2. SIM Alerts (Service Information Messages)
# ======================================================================
MAX_ALERT_DETAILS = 50


def parse_alerts(string_table: Any) -> dict[str, Any]:
    return parse_json_dict_section(string_table)


agent_section_hitachi_vsp_rest_alerts = AgentSection(
    name="hitachi_vsp_rest_alerts",
    parse_function=parse_alerts,
)


def discover_alerts(section: dict[str, Any]) -> DiscoveryResult:
    if section:
        yield Service()


def _severity_bucket(raw_level: str) -> str:
    low = raw_level.strip().lower()
    if low == "acute":
        return "Acute"
    if low == "serious":
        return "Serious"
    if low == "moderate":
        return "Moderate"
    if low in ("service", "minor", "warning", "info", "information"):
        return "Service"
    return "Other"


def _severity_state(bucket: str, params: Mapping[str, Any]) -> State:
    if bucket == "Acute":
        return State(int(params.get("state_acute", 2)))
    if bucket == "Serious":
        return State(int(params.get("state_serious", 2)))
    if bucket == "Moderate":
        return State(int(params.get("state_moderate", 1)))
    if bucket == "Service":
        return State(int(params.get("state_service", 1)))
    return State.WARN


def _format_failure_parts(alert: dict[str, Any]) -> str:
    action_codes = ensure_dict_list(alert.get("actionCodes"))
    parts: list[str] = []
    for ac in action_codes:
        part = sanitize_text(ac.get("possibleFailureParts"), "", 100)
        acc_loc = sanitize_text(ac.get("accLocation"), "", 64)
        if part:
            if acc_loc and acc_loc != "-":
                parts.append(f"{part} ({acc_loc})")
            else:
                parts.append(part)
    return ", ".join(parts)


def check_alerts(params: Mapping[str, Any], section: dict[str, Any]) -> CheckResult:
    if not section:
        return

    queried = [s for t in (section.get("queried_types") or []) if (s := sanitize_text(t, "", 16))]
    denied = [s for t in (section.get("permission_denied_types") or []) if (s := sanitize_text(t, "", 16))]
    truncated = safe_bool(section.get("truncated"), False)
    raw_alerts = ensure_dict_list(section.get("alerts"))
    norm_ignore = normalize_ignore_codes(params.get("ignore_reference_codes") or [])

    if not queried and not raw_alerts:
        if denied:
            denied_state = State(int(params.get("state_permission_denied", 0)))
            yield Result(
                state=denied_state,
                summary=(
                    f"SIM alerts endpoint returned HTTP 403 ({', '.join(denied)}) — "
                    "requires Support Personnel role (or disable 'alerts' section)"
                ),
            )
            return
        yield Result(
            state=State.UNKNOWN,
            summary="No alert locations could be queried from the storage system",
        )
        return

    active_alerts: list[tuple[State, str, dict[str, Any], str, str]] = []
    ignored_alerts: list[tuple[dict[str, Any], str, str]] = []
    counts: dict[str, int] = {"Acute": 0, "Serious": 0, "Moderate": 0, "Service": 0, "Other": 0}

    for alert in raw_alerts:
        raw_ref = alert.get("referenceCode")
        hex_code, dec_code = normalize_ref_code(raw_ref)
        if norm_ignore and ref_code_matches_ignore(
            raw_ref,
            norm_ignore,
            precomputed_ref=(hex_code, dec_code),
            normalized_ignore=norm_ignore,
        ):
            ignored_alerts.append((alert, hex_code, dec_code))
            continue
        bucket = _severity_bucket(str(alert.get("errorLevel") or ""))
        counts[bucket] = counts.get(bucket, 0) + 1
        st = _severity_state(bucket, params)
        active_alerts.append((st, bucket, alert, hex_code, dec_code))

    if not active_alerts:
        msg = f"No active SIM alerts (checked: {', '.join(queried) or 'all'})"
        if ignored_alerts:
            msg += f", {len(ignored_alerts)} ignored"
        details_lines = [f"Queried alert types: {', '.join(queried)}"]
        if ignored_alerts:
            details_lines.append("")
            details_lines.append("Ignored SIM Alerts:")
            for alert, hex_code, dec_code in ignored_alerts[:MAX_ALERT_DETAILS]:
                ref_disp = f"{hex_code} ({dec_code})" if dec_code else hex_code
                ts = sanitize_text(alert.get("occurenceTime") or alert.get("occurrenceTime"), "n/a", 40)
                loc = sanitize_text(alert.get("location"), "n/a", 64)
                detail_txt = sanitize_text(alert.get("errorDetail") or alert.get("errorSection"), "n/a", 200)
                details_lines.append(f"  [IGNORED] {ts} | {loc} | Ref: {ref_disp} | {detail_txt}")
            if len(ignored_alerts) > MAX_ALERT_DETAILS:
                details_lines.append(
                    f"  ... and {len(ignored_alerts) - MAX_ALERT_DETAILS} more ignored SIM alert(s)"
                )
        yield Result(state=State.OK, summary=msg, details="\n".join(details_lines))
        if truncated:
            yield Result(
                state=State.WARN,
                summary="SIM alert list reached maximum fetch cap (500 per type); consider clearing old SIMs",
            )
        return

    # Sort highest severity first (CRIT > WARN > UNKNOWN > OK)
    severity_rank = {State.CRIT: 0, State.WARN: 1, State.UNKNOWN: 2, State.OK: 3}
    active_alerts.sort(key=lambda item: severity_rank.get(item[0], 9))

    worst_state = State.worst(*(item[0] for item in active_alerts))
    count_parts = [f"{counts[k]} {k}" for k in ("Acute", "Serious", "Moderate", "Service", "Other") if counts[k] > 0]
    summary = f"{len(active_alerts)} active SIM alert(s): {', '.join(count_parts)}"
    if ignored_alerts:
        summary += f" ({len(ignored_alerts)} ignored)"

    # Highlight top 3 alerts directly in the summary
    top_snippets: list[str] = []
    for _st, bucket, alert, hex_code, _dec in active_alerts[:3]:
        loc = sanitize_text(alert.get("location") or alert.get("alertSourceType"), "?", 64)
        detail = sanitize_text(alert.get("errorDetail") or alert.get("errorSection"), "SIM", 60)
        top_snippets.append(f"{hex_code} [{bucket}] {loc}: {detail}")
    summary += " — " + "; ".join(top_snippets)

    details_lines = [f"Queried alert types: {', '.join(queried)}", ""]
    for _st, bucket, alert, hex_code, dec_code in active_alerts[:MAX_ALERT_DETAILS]:
        ref_disp = f"{hex_code} ({dec_code})" if dec_code else hex_code
        ts = sanitize_text(alert.get("occurenceTime") or alert.get("occurrenceTime"), "n/a", 40)
        loc = sanitize_text(alert.get("location") or alert.get("alertSourceType"), "n/a", 64)
        section_txt = sanitize_text(alert.get("errorSection"), "n/a", 100)
        detail_txt = sanitize_text(alert.get("errorDetail"), "n/a", 200)
        parts_txt = _format_failure_parts(alert)
        line = f"[{bucket.upper()}] {ts} | Loc: {loc} | SIM: {ref_disp} | {section_txt}: {detail_txt}"
        if parts_txt:
            line += f" | Possible failure parts: {parts_txt}"
        details_lines.append(line)
    if len(active_alerts) > MAX_ALERT_DETAILS:
        details_lines.append(
            f"... and {len(active_alerts) - MAX_ALERT_DETAILS} more active SIM alert(s)"
        )

    if ignored_alerts:
        details_lines.append("")
        details_lines.append("Ignored SIM Alerts:")
        for alert, hex_code, dec_code in ignored_alerts[:MAX_ALERT_DETAILS]:
            ref_disp = f"{hex_code} ({dec_code})" if dec_code else hex_code
            ts = sanitize_text(alert.get("occurenceTime") or alert.get("occurrenceTime"), "n/a", 40)
            loc = sanitize_text(alert.get("location"), "n/a", 64)
            detail_txt = sanitize_text(alert.get("errorDetail") or alert.get("errorSection"), "n/a", 200)
            details_lines.append(f"  [IGNORED] {ts} | Loc: {loc} | SIM: {ref_disp} | {detail_txt}")
        if len(ignored_alerts) > MAX_ALERT_DETAILS:
            details_lines.append(
                f"  ... and {len(ignored_alerts) - MAX_ALERT_DETAILS} more ignored SIM alert(s)"
            )

    yield Result(state=worst_state, summary=summary, details="\n".join(details_lines))
    if truncated:
        yield Result(
            state=State.WARN,
            summary="SIM alert list reached maximum fetch cap (500 per type); consider clearing old SIMs",
        )


check_plugin_hitachi_vsp_rest_alerts = CheckPlugin(
    name="hitachi_vsp_rest_alerts",
    service_name="SIM Alerts",
    discovery_function=discover_alerts,
    check_function=check_alerts,
    check_ruleset_name="hitachi_vsp_rest_alerts",
    check_default_parameters={
        "state_acute": 2,
        "state_serious": 2,
        "state_moderate": 1,
        "state_service": 1,
        "state_permission_denied": 0,
        "ignore_reference_codes": [],
    },
)
