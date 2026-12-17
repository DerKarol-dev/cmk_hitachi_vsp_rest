#!/usr/bin/env python3
"""Configure hitachi-sim-g350, hitachi-sim-e590, and hitachi-sim-b28 in Checkmk via REST API."""

from __future__ import annotations

import os
import pathlib
import sys
import uuid

import requests

API_BASE = "http://127.0.0.1:5000/cmk/check_mk/api/1.0"
SECRET_PATH = pathlib.Path(os.path.expanduser("~/var/check_mk/web/automation/automation.secret"))
SIM_HOSTS = [
    ("hitachi-sim-g350", "Hitachi VSP G350 (Classic /v1 Simulator)"),
    ("hitachi-sim-e590", "Hitachi VSP E590 (Classic /v1 Simulator)"),
    ("hitachi-sim-b28", "Hitachi VSP One B28 (Simple /simple/v1 Simulator)"),
]


def _get_session() -> requests.Session:
    session = requests.Session()
    session.headers.update({"Accept": "application/json", "Content-Type": "application/json"})
    if SECRET_PATH.exists():
        secret = SECRET_PATH.read_text(encoding="utf-8").strip()
        session.headers["Authorization"] = f"Bearer automation {secret}"
        return session
    session.auth = ("cmkadmin", "cmkadmin")
    return session


def _create_host(session: requests.Session, host_name: str, alias: str) -> None:
    check = session.get(f"{API_BASE}/objects/host_config/{host_name}")
    if check.status_code == 200:
        print(f"Host '{host_name}' already exists.")
        return

    payload = {
        "folder": "/",
        "host_name": host_name,
        "attributes": {
            "alias": alias,
            "tag_agent": "special-agents",
            "tag_snmp_ds": "no-snmp",
        },
    }
    resp = session.post(f"{API_BASE}/domain-types/host_config/collections/all", json=payload)
    if resp.status_code not in (200, 201):
        raise RuntimeError(f"Failed creating host {host_name}: {resp.status_code} {resp.text}")
    print(f"Created host '{host_name}' ({alias}).")


def _ensure_special_agent_rule(session: requests.Session) -> None:
    existing = session.get(
        f"{API_BASE}/domain-types/rule/collections/all",
        params={"ruleset_name": "special_agents:hitachi_vsp_rest"},
    )
    if existing.status_code == 200:
        rules = existing.json().get("value", [])
        if rules:
            print(
                f"Special agent rule 'special_agents:hitachi_vsp_rest' already exists ({len(rules)} rule(s))."
            )
            return

    pw_uuid = str(uuid.uuid4())
    value_raw = repr(
        {
            "username": "monitoring",
            "password": ("cmk_postprocessed", "explicit_password", (pw_uuid, "hitachi123")),
            "protocol": "https",
            "port": 443,
            "verify_ssl": False,
            "tls_min_version": "tls12",
            "api_mode": "auto",
            "timeout": 15,
            "sections": ["system", "components", "drives", "alerts", "ports"],
            "check_mgmt_reachability": True,
            "mgmt_reachability_port": 443,
            "mgmt_reachability_timeout": 3,
            "mgmt_reachability_targets": ["CTL1"],
        }
    )

    payload = {
        "ruleset": "special_agents:hitachi_vsp_rest",
        "folder": "/",
        "properties": {
            "description": "Hitachi VSP REST API Simulators (G350, E590, VSP One B28)",
            "disabled": False,
        },
        "value_raw": value_raw,
        "conditions": {
            "host_name": {
                "match_on": [name for name, _ in SIM_HOSTS],
                "operator": "one_of",
            }
        },
    }
    resp = session.post(f"{API_BASE}/domain-types/rule/collections/all", json=payload)
    if resp.status_code not in (200, 201):
        raise RuntimeError(f"Failed creating rule: {resp.status_code} {resp.text}")
    print("Created special agent rule 'special_agents:hitachi_vsp_rest'.")


def _activate_changes(session: requests.Session) -> None:
    resp = session.post(
        f"{API_BASE}/domain-types/activation_run/actions/activate-changes/invoke",
        headers={"If-Match": "*"},
        json={"sites": ["cmk"], "force_foreign_changes": True},
    )
    if resp.status_code in (200, 204):
        print("Activated Checkmk changes.")
    elif resp.status_code == 422 and "no changes" in resp.text.lower():
        print("No pending changes to activate.")
    else:
        print(f"Activation response ({resp.status_code}): {resp.text[:300]}")


def main() -> int:
    session = _get_session()
    for host_name, alias in SIM_HOSTS:
        _create_host(session, host_name, alias)
    _ensure_special_agent_rule(session)
    _activate_changes(session)
    return 0


if __name__ == "__main__":
    sys.exit(main())
