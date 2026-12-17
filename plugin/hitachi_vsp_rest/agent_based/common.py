# Copyright (C) 2026 DerKarol
# SPDX-License-Identifier: GPL-2.0-or-later
"""Shared helpers for Hitachi VSP REST-API agent-based check plugins."""

from __future__ import annotations

import json
import math
import re
from typing import Any

from cmk.agent_based.v2 import State, StringTable

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]+")

NOT_INSTALLED_STATES = frozenset(
    {
        "not installed",
        "not_installed",
        "notinstalled",
        "uninstalled",
        "absent",
        "vacant",
        "unmounted",
        "none",
        "n/a",
    }
)

HARDWARE_DISCOVERY_DEFAULTS: dict[str, Any] = {
    "discover_not_installed": False,
}

DRIVE_DISCOVERY_DEFAULTS: dict[str, Any] = {
    "drive_mode": "summary",
}

_OK_HW_STATES = frozenset(
    {
        "normal",
        "nml",
        "ok",
        "good",
        "online",
        "installed",
        "mounted",
        "ready",
        "healthy",
        "active",
    }
)

_WARN_HW_STATES = frozenset(
    {
        "warning",
        "degraded",
        "caution",
        "marginal",
        "maintenance",
        "replacing",
        "charging",
        "war",
        "cpy",
        "cpi",
        "rsv",
        "service",
        "moderate",
        "minor",
    }
)

_CRIT_HW_STATES = frozenset(
    {
        "failed",
        "failure",
        "fault",
        "faulty",
        "blocked",
        "error",
        "offline",
        "abnormal",
        "disconnected",
        "dead",
        "critical",
        "acute",
        "serious",
        "fai",
        "blk",
        "replace",
    }
)


def parse_json_section(string_table: StringTable) -> Any:
    """Parse a :sep(0) single-line or multi-line JSON agent section."""
    if not string_table:
        return None
    raw = "\n".join(line[0] for line in string_table if line)
    if not raw.strip():
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


def parse_json_dict_section(string_table: StringTable) -> dict[str, Any]:
    """Parse a JSON section expecting a top-level JSON object."""
    raw = parse_json_section(string_table)
    return raw if isinstance(raw, dict) else {}


def ensure_dict_list(raw: Any) -> list[dict[str, Any]]:
    """Safely extract a list of dicts from a parsed JSON section."""
    if isinstance(raw, list):
        return [entry for entry in raw if isinstance(entry, dict)]
    if isinstance(raw, dict):
        return [raw]
    return []


def safe_float(value: Any) -> float | None:
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(parsed):
        return None
    return parsed


def safe_int(value: Any) -> int | None:
    parsed = safe_float(value)
    if parsed is None:
        return None
    return int(parsed)


def safe_bool(value: Any, default: bool = False) -> bool:
    """Safely convert JSON booleans, numeric 0/1, or string booleans ('true'/'false')."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes", "on", "enabled"):
            return True
        if low in ("false", "0", "no", "off", "disabled", ""):
            return False
    return default


def sanitize_text(value: Any, default: str = "", max_len: int = 200) -> str:
    """Strip ANSI escape sequences, control chars, and line separators from untrusted API text."""
    if value is None:
        return default
    text = str(value)
    text = _ANSI_ESCAPE_RE.sub("", text)
    text = _CTRL_CHARS_RE.sub(" ", text).strip()
    if not text:
        return default
    if len(text) > max_len:
        return text[: max_len - 3] + "..."
    return text


def is_not_installed(status_value: Any) -> bool:
    """Return True if a Hitachi hardware slot reports Not Installed / absent."""
    return str(status_value or "").strip().lower() in NOT_INSTALLED_STATES


def evaluate_hw_status(status_value: Any) -> State:
    """Map Hitachi VSP component status strings (including compound strings like 'Warning (FAN)') to Checkmk State."""
    raw = str(status_value or "").strip()
    if not raw:
        return State.UNKNOWN
    low = raw.lower()
    if low in _OK_HW_STATES:
        return State.OK
    if low in _WARN_HW_STATES:
        return State.WARN
    if low in _CRIT_HW_STATES:
        return State.CRIT
    if low in ("unknown", "unk"):
        return State.UNKNOWN

    # Handle compound Hitachi status texts such as "Warning (FAN)" or "Blocked (Failure)"
    if any(tok in low for tok in ("fail", "fault", "error", "crit", "acute", "serious", "blocked", "dead")):
        return State.CRIT
    if any(tok in low for tok in ("warn", "degrad", "caut", "maint", "copy", "replac", "charg")):
        return State.WARN
    if "normal" in low or "good" in low:
        return State.OK
    return State.WARN


def normalize_ref_code(raw_code: Any) -> tuple[str, str]:
    """Return (hex_display, decimal_str) for a Hitachi SIM referenceCode.

    Hitachi REST API typically returns referenceCode as an integer (e.g. 8193792 -> 0x7D0700),
    or occasionally as a hex string (e.g. '7D0700' or '0x7D0700').
    """
    if raw_code is None or raw_code == "":
        return ("unknown", "")
    if isinstance(raw_code, int) and not isinstance(raw_code, bool):
        if raw_code < 0:
            return (str(raw_code), "")
        return (f"0x{raw_code:06X}", str(raw_code))
    text = str(raw_code).strip()
    if not text or text.startswith("-"):
        return (text or "unknown", "")
    if text.lower().startswith("0x"):
        try:
            num = int(text, 16)
            if num < 0:
                return (text, "")
            return (f"0x{num:06X}", str(num))
        except ValueError:
            return (text.upper(), "")
    if text.isdigit():
        num = int(text)
        return (f"0x{num:06X}", str(num))
    try:
        num = int(text, 16)
        if num < 0:
            return (text, "")
        return (f"0x{num:06X}", str(num))
    except ValueError:
        return (text, "")


def normalize_ignore_codes(ignore_codes: set[str] | frozenset[str] | list[str]) -> frozenset[str]:
    """Pre-normalize configured SIM ignore codes once into a fast lookup set."""
    normalized: set[str] = set()
    for entry in ignore_codes:
        norm = str(entry).strip().lower()
        if not norm:
            continue
        normalized.add(norm)
        stripped = norm.removeprefix("0x")
        normalized.add(stripped)
        normalized.add(stripped.lstrip("0") or "0")
    return frozenset(normalized)


def ref_code_matches_ignore(
    raw_code: Any,
    ignore_codes: set[str] | frozenset[str],
    *,
    precomputed_ref: tuple[str, str] | None = None,
    normalized_ignore: frozenset[str] | None = None,
) -> bool:
    """Check whether a SIM referenceCode matches any user-configured ignore entry (hex or decimal)."""
    norm_set = normalized_ignore if normalized_ignore is not None else normalize_ignore_codes(ignore_codes)
    if not norm_set:
        return False
    hex_str, dec_str = precomputed_ref if precomputed_ref is not None else normalize_ref_code(raw_code)
    hex_low = hex_str.lower()
    hex_bare = hex_low.removeprefix("0x")
    candidates = {
        str(raw_code).strip().lower(),
        hex_low,
        hex_bare,
        hex_bare.lstrip("0") or "0",
    }
    if dec_str:
        candidates.add(dec_str.lower())
    return not candidates.isdisjoint(norm_set)


def extract_login_identifier(login: dict[str, Any]) -> str:
    """Extract and sanitize a host initiator identifier (FC WWN or iSCSI IQN)."""
    raw = (
        login.get("loginWwn")
        or login.get("loginIscsiName")
        or login.get("wwn")
        or ""
    )
    return sanitize_text(raw, "", 96)


def format_host_group(login: dict[str, Any]) -> str:
    """Format resolved host group name and ID (e.g. 'esxi-cluster01 (CL1-A,1)')."""
    hg_name = sanitize_text(login.get("hostGroupName"), "", 64)
    hg_id = sanitize_text(login.get("hostGroupId"), "", 32)
    if hg_name == "-":
        hg_name = ""
    if hg_id == "-":
        hg_id = ""
    if hg_name and hg_id and hg_name != hg_id:
        return f"{hg_name} ({hg_id})"
    return hg_name or hg_id or "-"
