"""Unit & live simulator integration tests for hitachi_vsp_rest."""

from __future__ import annotations

import io
import json
import pathlib
import ssl
import subprocess
import threading
from contextlib import redirect_stdout
from http.server import ThreadingHTTPServer
from typing import Any

import pytest
import requests

import app as sim_app
from cmk.agent_based.v2 import State
from cmk_addons.plugins.hitachi_vsp_rest.agent_based import (
    drives,
    hardware,
    inventory,
    system_alerts,
)
from cmk_addons.plugins.hitachi_vsp_rest.special_agents import agent_hitachi_vsp_rest
from profiles import StorageProfile


def _generate_self_signed_cert(tmp_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    cert = tmp_path / "server.crt"
    key = tmp_path / "server.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


@pytest.fixture()
def hitachi_sim_server(tmp_path: pathlib.Path) -> Any:
    cert, key = _generate_self_signed_cert(tmp_path)
    sim_app.profile = StorageProfile("vsp_g700", "healthy")
    sim_app.active_sessions.clear()

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), sim_app.HitachiVSPRESTHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    port = httpd.server_address[1]

    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield port, sim_app
    finally:
        httpd.shutdown()
        httpd.server_close()


def _parse_agent_sections(stdout_text: str) -> dict[str, Any]:
    sections: dict[str, Any] = {}
    current_name: str | None = None
    lines: list[str] = []
    for line in stdout_text.splitlines():
        if line.startswith("<<<") and line.endswith(">>>"):
            if current_name is not None:
                sections[current_name] = json.loads("\n".join(lines))
            header = line[3:-3].split(":")[0]
            current_name = header
            lines = []
        elif current_name is not None and line.strip():
            lines.append(line)
    if current_name is not None:
        sections[current_name] = json.loads("\n".join(lines))
    return sections


def test_simulator_end_to_end_healthy_and_scenarios(hitachi_sim_server: Any) -> None:
    port, sim_mod = hitachi_sim_server

    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = agent_hitachi_vsp_rest.main(
            [
                "127.0.0.1",
                "--port",
                str(port),
                "--username",
                sim_mod.SIM_USER,
                "--password",
                sim_mod.SIM_PASSWORD,
                "--no-cert-check",
            ]
        )
    assert rc == 0
    # Verify session was cleanly logged out
    assert len(sim_mod.active_sessions) == 0

    sections = _parse_agent_sections(buf.getvalue())
    assert "hitachi_vsp_rest_system" in sections
    assert "hitachi_vsp_rest_components" in sections
    assert "hitachi_vsp_rest_drives" in sections
    assert "hitachi_vsp_rest_alerts" in sections

    # Check system & alerts in healthy state
    sys_sec = system_alerts.parse_system([[json.dumps(sections["hitachi_vsp_rest_system"])]])
    sys_res = [r for r in system_alerts.check_system({}, sys_sec) if hasattr(r, "state")]
    assert all(r.state == State.OK for r in sys_res)

    alerts_sec = system_alerts.parse_alerts([[json.dumps(sections["hitachi_vsp_rest_alerts"])]])
    alerts_res = [r for r in system_alerts.check_alerts({}, alerts_sec) if hasattr(r, "state")]
    assert all(r.state == State.OK for r in alerts_res)

    # Check hardware components
    comp_sec = hardware.parse_components([[json.dumps(sections["hitachi_vsp_rest_components"])]])
    for item in hardware.discover_controllers({}, comp_sec):
        res = [r for r in hardware.check_controllers(item.item, comp_sec) if hasattr(r, "state")]
        assert all(r.state == State.OK for r in res)

    # Check drives summary
    drv_sec = drives.parse_drives([[json.dumps(sections["hitachi_vsp_rest_drives"])]])
    drv_res = [r for r in drives.check_drives_summary({}, drv_sec) if hasattr(r, "state")]
    assert all(r.state == State.OK for r in drv_res)

    # Check inventory runs cleanly
    inv_items = list(inventory.inventory_hitachi_vsp_rest(sys_sec, comp_sec, drv_sec))
    assert len(inv_items) > 0

    # Switch scenario to critical via HTTP endpoint and re-run special agent
    resp = requests.post(
        f"https://127.0.0.1:{port}/_sim/scenario",
        json={"scenario": "critical"},
        verify=False,
        timeout=5,
    )
    assert resp.status_code == 200

    buf_crit = io.StringIO()
    with redirect_stdout(buf_crit):
        rc_crit = agent_hitachi_vsp_rest.main(
            [
                "127.0.0.1",
                "--port",
                str(port),
                "--username",
                sim_mod.SIM_USER,
                "--password",
                sim_mod.SIM_PASSWORD,
                "--no-cert-check",
            ]
        )
    assert rc_crit == 0
    sections_crit = _parse_agent_sections(buf_crit.getvalue())
    alerts_crit = system_alerts.parse_alerts([[json.dumps(sections_crit["hitachi_vsp_rest_alerts"])]])
    alerts_crit_res = [r for r in system_alerts.check_alerts({}, alerts_crit) if hasattr(r, "state")]
    assert any(r.state == State.CRIT for r in alerts_crit_res)
