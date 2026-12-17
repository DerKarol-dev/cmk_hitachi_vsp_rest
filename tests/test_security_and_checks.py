"""Security hardening, manifest compliance, and check plugin unit tests for hitachi_vsp_rest."""

from __future__ import annotations

import ast
import base64
import gzip
import io
import json
import os
import pathlib
import stat
from contextlib import redirect_stderr, redirect_stdout
from typing import Any

import pytest

from cmk.agent_based.v2 import State
from cmk_addons.plugins.hitachi_vsp_rest.agent_based import (
    common,
    drives,
    hardware,
    inventory,
    mgmt_reachability,
    ports,
    system_alerts,
)
from cmk_addons.plugins.hitachi_vsp_rest.special_agents import agent_hitachi_vsp_rest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGIN_DIR = REPO_ROOT / "plugin" / "hitachi_vsp_rest"
MANIFEST_PATH = REPO_ROOT / "plugin" / "manifest"


# ---------------------------------------------------------------------------
# 1. Input Validation, Password Store Jail & Redaction
# ---------------------------------------------------------------------------
def test_host_and_storage_id_validation() -> None:
    assert agent_hitachi_vsp_rest._format_and_validate_host("10.0.0.10") == "10.0.0.10"
    assert agent_hitachi_vsp_rest._format_and_validate_host("2001:db8::1") == "[2001:db8::1]"
    assert agent_hitachi_vsp_rest._format_and_validate_host("vsp-ctl1.corp.local") == "vsp-ctl1.corp.local"

    for bad_host in ("", "evil.com@10.0.0.10", "10.0.0.10/evil", "host name", "-badhost", "a" * 254):
        with pytest.raises(ValueError):
            agent_hitachi_vsp_rest._format_and_validate_host(bad_host)

    assert agent_hitachi_vsp_rest._validate_storage_device_id("836000412345") == "836000412345"
    for bad_id in ("", "../etc/passwd", "836000/../../x", "-bad"):
        with pytest.raises(ValueError):
            agent_hitachi_vsp_rest._validate_storage_device_id(bad_id)


def test_password_store_jail_and_symlink_protection(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    omd_root = tmp_path / "site"
    pw_dir = omd_root / "var" / "check_mk"
    pw_dir.mkdir(parents=True)
    pw_file = pw_dir / "stored_passwords"
    pw_file.write_text("vsp_ro:SuperSecretPass!\n", encoding="utf-8")

    outside = tmp_path / "outside_secret"
    outside.write_text("vsp_ro:LeakedOutside!\n", encoding="utf-8")

    symlink_escape = pw_dir / "escape_link"
    symlink_escape.symlink_to(outside)

    monkeypatch.setenv("OMD_ROOT", str(omd_root))

    # Valid jailed password store file resolves cleanly
    assert agent_hitachi_vsp_rest._resolve_password(None, f"vsp_ro:{pw_file}") == "SuperSecretPass!"

    # Outside path, path traversal, and symlink escape must be rejected
    with pytest.raises(RuntimeError, match="outside Checkmk site"):
        agent_hitachi_vsp_rest._resolve_password(None, f"vsp_ro:{outside}")

    traversal = f"{pw_dir}/../../../outside_secret"
    with pytest.raises(RuntimeError, match="outside Checkmk site"):
        agent_hitachi_vsp_rest._resolve_password(None, f"vsp_ro:{traversal}")

    with pytest.raises(RuntimeError, match="outside Checkmk site"):
        agent_hitachi_vsp_rest._resolve_password(None, f"vsp_ro:{symlink_escape}")


def test_secret_redaction_masks_password_basic_and_token() -> None:
    user = "monitoring"
    pw = "UltraSecret#2026"
    b64 = base64.b64encode(f"{user}:{pw}".encode()).decode("ascii")
    tok = "abcdef0123456789abcdef0123456789"
    raw = f"HTTP 500 echo password={pw} header=Basic {b64} auth=Session {tok}\nnextline"
    redacted = agent_hitachi_vsp_rest._sanitize_log_text(
        agent_hitachi_vsp_rest._redact_secrets(raw, (pw, b64, tok)),
        300,
    )
    assert pw not in redacted
    assert b64 not in redacted
    assert tok not in redacted
    assert "\n" not in redacted
    assert redacted.count("[REDACTED]") == 3


def test_cli_rejects_invalid_sections_and_boundaries() -> None:
    err_buf = io.StringIO()
    with redirect_stderr(err_buf):
        rc = agent_hitachi_vsp_rest.main(
            [
                "127.0.0.1",
                "--username",
                "monitoring",
                "--password",
                "MyCliSecretPass",
                "--sections",
                "system,unknown_section",
            ]
        )
    assert rc == 1
    assert "Invalid section" in err_buf.getvalue()
    assert "MyCliSecretPass" not in err_buf.getvalue()

    for bad_args in (
        ["--port", "70000"],
        ["--timeout", "999"],
        ["--max-runtime", "5"],
        ["--max-sessions", "9"],
        ["--alert-types", "INVALID"],
    ):
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc = agent_hitachi_vsp_rest.main(
                ["127.0.0.1", "--username", "monitoring", "--password", "pw", *bad_args]
            )
        assert rc == 1


# ---------------------------------------------------------------------------
# 2. HTTP / Decompression-Bomb / Redirect Guards (CVE-2026-21441/44432)
# ---------------------------------------------------------------------------
class _FakeRaw:
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    def stream(self, _chunk_size: int, decode_content: bool = False) -> Any:
        assert decode_content is False
        yield from self._chunks


class _FakeResponse:
    def __init__(self, status_code: int, headers: dict[str, str], chunks: list[bytes]) -> None:
        self.status_code = status_code
        self.headers = headers
        self.raw = _FakeRaw(chunks)
        self._content_consumed = False


def test_read_limited_guards() -> None:
    client = agent_hitachi_vsp_rest.HitachiVSPRESTClient(
        host="127.0.0.1",
        username="monitoring",
        password="secret",
        verify_ssl=False,
    )
    assert client.session.trust_env is False

    # 3xx redirect must be rejected immediately without reading body
    with pytest.raises(RuntimeError, match="HTTP redirect"):
        client._read_limited(_FakeResponse(302, {"Location": "https://evil.example"}, [b"x"]), 1024, "test")

    # Stacked Content-Encoding must be rejected
    with pytest.raises(RuntimeError, match="stacked Content-Encoding"):
        client._read_limited(_FakeResponse(200, {"Content-Encoding": "gzip, gzip"}, [b"x"]), 1024, "test")

    # Unsupported encoding (br/zstd) must be rejected
    with pytest.raises(RuntimeError, match="unsupported Content-Encoding"):
        client._read_limited(_FakeResponse(200, {"Content-Encoding": "br"}, [b"x"]), 1024, "test")

    # Oversized Content-Length must be rejected
    with pytest.raises(RuntimeError, match="Content-Length"):
        client._read_limited(_FakeResponse(200, {"Content-Length": "99999999"}, [b"x"]), 1024, "test")

    # Gzip decompression bomb must be rejected at max_bytes
    bomb = gzip.compress(b"A" * 10000)
    with pytest.raises(RuntimeError, match="exceeded maximum allowed response size"):
        client._read_limited(_FakeResponse(200, {"Content-Encoding": "gzip"}, [bomb]), 512, "test")

    # Valid small gzip payload succeeds
    small = gzip.compress(b'{"ok":true}')
    assert client._read_limited(_FakeResponse(200, {"Content-Encoding": "gzip"}, [small]), 1024, "test") == b'{"ok":true}'


def test_ssl_verification_rejects_self_signed_and_failover_works(hitachi_sim_server: Any) -> None:
    port, sim_mod = hitachi_sim_server

    # Default verify_ssl=True MUST reject self-signed simulator cert
    err_buf = io.StringIO()
    with redirect_stderr(err_buf):
        rc = agent_hitachi_vsp_rest.main(
            [
                "127.0.0.1",
                "--port",
                str(port),
                "--username",
                sim_mod.SIM_USER,
                "--password",
                sim_mod.SIM_PASSWORD,
            ]
        )
    assert rc == 1
    assert sim_mod.SIM_PASSWORD not in err_buf.getvalue()

    # Failover from unreachable primary port (closed localhost? Use unroutable primary host) -> simulator secondary
    # Here we test _connect_with_failover directly with primary failing connection & secondary succeeding
    out_buf = io.StringIO()
    with redirect_stdout(out_buf):
        rc_fo = agent_hitachi_vsp_rest.main(
            [
                "127.0.0.2",
                "--secondary-host",
                "127.0.0.1",
                "--port",
                str(port),
                "--username",
                sim_mod.SIM_USER,
                "--password",
                sim_mod.SIM_PASSWORD,
                "--no-cert-check",
                "--timeout",
                "2",
                "--sections",
                "system",
            ]
        )
    assert rc_fo == 0
    assert len(sim_mod.active_sessions) == 0
    lines = [ln for ln in out_buf.getvalue().splitlines() if ln and not ln.startswith("<<<")]
    sys_payload = json.loads(lines[0])
    assert sys_payload["failoverActive"] is True
    assert sys_payload["connectedHost"] == "127.0.0.1"
    res = list(system_alerts.check_system({"state_failover": 1}, sys_payload))
    assert any(r.state == State.WARN for r in res)


# ---------------------------------------------------------------------------
# 3. Common Helpers, Check Plugins & Edge Cases
# ---------------------------------------------------------------------------
def test_common_helpers_and_nan_safety() -> None:
    assert common.safe_float("nan") is None
    assert common.safe_float("inf") is None
    assert common.safe_float("-inf") is None
    assert common.safe_int("nan") is None
    assert common.safe_float("42.5") == 42.5
    assert common.safe_bool("true") is True
    assert common.safe_bool("0") is False
    assert common.sanitize_text("\x1b[31mError\x1b[0m\r\nLine2") == "Error Line2"
    assert common.evaluate_hw_status("Warning (FAN)") == State.WARN
    assert common.evaluate_hw_status("Blocked (Failure)") == State.CRIT
    assert common.evaluate_hw_status("Normal") == State.OK
    assert common.normalize_ref_code(8193792) == ("0x7D0700", "8193792")
    assert common.normalize_ref_code(-5) == ("-5", "")
    assert common.ref_code_matches_ignore(8193792, {"7d0700"}) is True
    assert common.ref_code_matches_ignore("0x7D0700", {"8193792"}) is True


def test_sim_alerts_ignore_and_detail_cap() -> None:
    alerts_list = [
        {
            "referenceCode": 8193792 + idx,
            "errorLevel": "Moderate",
            "location": "DKC",
            "errorSection": "Cache",
            "errorDetail": f"Test alert {idx}",
            "occurenceTime": "2026-12-16T10:00:00Z",
        }
        for idx in range(60)
    ]
    section = {"queried_types": ["DKC"], "truncated": False, "alerts": alerts_list}
    res = list(
        system_alerts.check_alerts(
            {"ignore_reference_codes": ["0x7D0700"]},
            section,
        )
    )
    assert len(res) == 1
    assert res[0].state == State.WARN
    assert "59 active SIM alert(s)" in res[0].summary
    assert "(1 ignored)" in res[0].summary
    assert "... and 9 more active SIM alert(s)" in res[0].details


def test_hardware_discovery_and_drive_modes() -> None:
    comp_section = hardware.parse_components(
        [
            [
                json.dumps(
                    {
                        "psus": [
                            {"location": "CBX-0-PSU-1", "status": "Normal", "inputPowerStatus": "Normal"},
                            {"location": "CBX-0-PSU-2", "status": "Not Installed"},
                        ]
                    }
                )
            ]
        ]
    )
    default_items = [s.item for s in hardware.discover_psus({"discover_not_installed": False}, comp_section)]
    assert default_items == ["CBX-0-PSU-1"]
    all_items = [s.item for s in hardware.discover_psus({"discover_not_installed": True}, comp_section)]
    assert all_items == ["CBX-0-PSU-1", "CBX-0-PSU-2"]

    drv_section = drives.parse_drives(
        [
            [
                json.dumps(
                    [
                        {"driveLocationId": "0-10", "status": "NML", "usageType": "DATA"},
                        {"driveLocationId": "0-2", "status": "FAI", "usageType": "DATA", "parityGroupId": "1-1"},
                    ]
                )
            ]
        ]
    )
    assert list(drives.discover_drives_summary({"drive_mode": "summary"}, drv_section))
    assert not list(drives.discover_drives_individual({"drive_mode": "summary"}, drv_section))
    assert len(list(drives.discover_drives_individual({"drive_mode": "individual"}, drv_section))) == 2

    sum_res = list(
        drives.check_drives_summary(
            {"min_healthy_spares_warn": 1, "min_healthy_spares_crit": 0},
            drv_section,
        )
    )
    assert any(r.state == State.CRIT for r in sum_res)
    assert any("hot-spares below warning minimum" in r.summary for r in sum_res)

    ind_res = list(drives.check_drives_individual("0-2", drv_section))
    assert ind_res[0].state == State.CRIT

    inv_rows = list(inventory.inventory_hitachi_vsp_rest({"model": "VSP G350"}, comp_section, drv_section, None))
    assert len(inv_rows) >= 4


def test_vsp_one_simple_auto_fallback_ports_and_reachability(hitachi_sim_server: Any) -> None:
    from profiles import StorageProfile

    port, sim_mod = hitachi_sim_server
    sim_mod.profile = StorageProfile("vsp_one_simple", "healthy")

    # 1. api_mode=auto transparently falls back from /v1 (404) to VSP One /simple/v1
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
                "--sections",
                "system,drives,alerts,ports",
                "--fetch-port-logins",
                "--check-mgmt-reachability",
                "--mgmt-reachability-port",
                str(port),
                "--mgmt-reachability-targets",
                "CTL1",
            ]
        )
    assert rc == 0
    assert len(sim_mod.active_sessions) == 0

    raw_sections: dict[str, Any] = {}
    cur = None
    lines: list[str] = []
    for ln in buf.getvalue().splitlines():
        if ln.startswith("<<<") and ln.endswith(">>>"):
            if cur:
                raw_sections[cur] = json.loads("\n".join(lines))
            cur = ln[3:-3].split(":")[0]
            lines = []
        elif cur and ln.strip():
            lines.append(ln)
    if cur:
        raw_sections[cur] = json.loads("\n".join(lines))

    assert raw_sections["hitachi_vsp_rest_system"]["apiMode"] == "vsp_one_simple"
    assert raw_sections["hitachi_vsp_rest_system"]["model"] == "VSP One B28"
    assert len(raw_sections["hitachi_vsp_rest_drives"]) == 3
    assert raw_sections["hitachi_vsp_rest_drives"][0]["usageType"] == "DATA"

    # System check evaluates VSP One healthStatuses cleanly
    sys_res = [r for r in system_alerts.check_system({}, raw_sections["hitachi_vsp_rest_system"]) if hasattr(r, "state")]
    assert all(r.state == State.OK for r in sys_res)

    # FC Port & opt-in Host Login checks
    port_sec = ports.parse_ports([[json.dumps(raw_sections["hitachi_vsp_rest_ports"])]])
    discovered_ports = list(ports.discover_ports(ports.PORT_DISCOVERY_DEFAULTS, port_sec))
    assert len(discovered_ports) == 2
    assert discovered_ports[0].parameters == {"expected_logged_in": 2}
    # Host logins MUST be disabled by default
    assert list(ports.discover_host_logins(ports.PORT_DISCOVERY_DEFAULTS, port_sec)) == []
    # When opted in, discovers online host logins
    opt_in_logins = list(ports.discover_host_logins({"discover_host_logins": True}, port_sec))
    assert len(opt_in_logins) == 3
    ok_login_res = list(ports.check_host_logins(opt_in_logins[0].item, {"state_logged_out": 2}, port_sec))
    assert ok_login_res[0].state == State.OK

    # Simulate host login going offline -> CRIT
    port_sec["CL1-A"]["logins"][0]["isLoggedIn"] = False
    port_sec["CL1-A"]["logins"][1]["isLoggedIn"] = False
    lost_port_res = list(
        ports.check_ports("CL1-A", {"expected_logged_in": 2, "state_all_logins_lost": 1}, port_sec)
    )
    assert any(hasattr(r, "state") and r.state == State.WARN for r in lost_port_res)
    down_login_res = list(ports.check_host_logins(opt_in_logins[0].item, {"state_logged_out": 2}, port_sec))
    assert down_login_res[0].state == State.CRIT

    # Management reachability section & check (CTL1 was probed via API IP 192.168.102.11 or fallback)
    # Test direct check behavior for reachable & unreachable + single metric emission
    reach_sec = mgmt_reachability.parse_mgmt_reachability(
        [
            [
                json.dumps(
                    [
                        {
                            "target": "CTL1",
                            "address": "127.0.0.1",
                            "port": port,
                            "source": "configured",
                            "reachable": True,
                            "latency_ms": 1.25,
                            "error": "",
                        },
                        {
                            "target": "CTL2",
                            "address": "192.168.102.12",
                            "port": 443,
                            "source": "api",
                            "reachable": False,
                            "latency_ms": None,
                            "error": "timed out",
                        },
                    ]
                )
            ]
        ]
    )
    ctl1_res = list(mgmt_reachability.check_mgmt_reachability("CTL1", {"state_unreachable": 2}, reach_sec))
    assert any(hasattr(r, "state") and r.state == State.OK for r in ctl1_res)
    metrics = [r for r in ctl1_res if hasattr(r, "name")]
    assert len(metrics) == 1 and metrics[0].name == "hitachi_vsp_rest_mgmt_tcp_latency"

    ctl2_res = list(mgmt_reachability.check_mgmt_reachability("CTL2", {"state_unreachable": 2}, reach_sec))
    assert any(hasattr(r, "state") and r.state == State.CRIT for r in ctl2_res)

    # API IP validator rejects loopback / link-local / multicast / reserved / IPv4-mapped IPv6 bypasses
    assert agent_hitachi_vsp_rest._extract_valid_api_ip("127.0.0.1") is None
    assert agent_hitachi_vsp_rest._extract_valid_api_ip("fe80::1%eth0") is None
    assert agent_hitachi_vsp_rest._extract_valid_api_ip("::ffff:127.0.0.1") is None
    assert agent_hitachi_vsp_rest._extract_valid_api_ip("::ffff:169.254.169.254") is None
    assert agent_hitachi_vsp_rest._extract_valid_api_ip("240.0.0.1") is None
    assert agent_hitachi_vsp_rest._extract_valid_api_ip("::ffff:10.20.30.40") == "10.20.30.40"
    assert agent_hitachi_vsp_rest._extract_valid_api_ip("10.20.30.40/24") == "10.20.30.40"
    assert agent_hitachi_vsp_rest._extract_valid_api_ip("2001:db8::10/64") == "2001:db8::10"

    # safe_float rejects bool and non-finite floats
    assert common.safe_float(True) is None
    assert common.safe_float(False) is None
    assert common.safe_float(float("nan")) is None
    assert common.safe_float(float("inf")) is None
    assert common.safe_float("35") == 35.0

    # Inventory includes ports when section is provided
    inv_rows = list(inventory.inventory_hitachi_vsp_rest({"model": "VSP One B28"}, None, None, port_sec))
    assert any(getattr(r, "path", None) == ["hardware", "storage", "ports"] for r in inv_rows)


def test_real_g350_schema_components_sfps_power_and_403_alerts(hitachi_sim_server: Any) -> None:
    from profiles import StorageProfile

    port, sim_mod = hitachi_sim_server
    sim_mod.profile = StorageProfile("vsp_g350", "healthy")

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
    assert len(sim_mod.active_sessions) == 0

    raw_sections: dict[str, Any] = {}
    cur = None
    lines: list[str] = []
    for ln in buf.getvalue().splitlines():
        if ln.startswith("<<<") and ln.endswith(">>>"):
            if cur:
                raw_sections[cur] = json.loads("\n".join(lines))
            cur = ln[3:-3].split(":")[0]
            lines = []
        elif cur and ln.strip():
            lines.append(ln)
    if cur:
        raw_sections[cur] = json.loads("\n".join(lines))

    # System includes powerConsumption (W) and upsMode from real G350 /components/instance
    sys_sec = raw_sections["hitachi_vsp_rest_system"]
    assert sys_sec["powerConsumption"] == 339
    assert sys_sec["upsMode"] == "Standard Mode"
    sys_res = list(system_alerts.check_system({}, sys_sec))
    assert any(hasattr(r, "name") and r.name == "hitachi_vsp_rest_power_consumption" and r.value == 339.0 for r in sys_res)

    # Components normalized dkcpss -> psus, driveBoxes -> boxes (with led->Normal), top-level chbs/cache -> ctls, sfps
    comp_sec = hardware.parse_components([[json.dumps(raw_sections["hitachi_vsp_rest_components"])]])
    assert sorted(comp_sec["psus"].keys()) == ["DKCPS1", "DKCPS2"]
    assert sorted(comp_sec["boxes"].keys()) == ["DB-00"]
    assert comp_sec["boxes"]["DB-00"]["status"] == "Normal"
    assert len(comp_sec["fans"]) == 4
    assert sorted(comp_sec["bkmfs"].keys()) == ["BKM-1", "BKM-2"]
    assert len(comp_sec["sfps"]) == 4

    ctl1_res = list(hardware.check_controllers("CTL1", comp_sec))
    assert ctl1_res[0].state == State.OK
    assert "CHB-1A" in ctl1_res[0].details
    assert "CTL1 CMG0" in ctl1_res[0].details
    assert "CFM-1" in ctl1_res[0].details

    sfp_res = list(hardware.check_sfps(comp_sec))
    assert sfp_res[0].state == State.OK
    assert "Total: 4 (4 Normal, 3 Connected)" in sfp_res[0].summary

    # HTTP 403 permission denied on /alerts produces clear actionable message (default OK, configurable)
    denied_default = list(
        system_alerts.check_alerts(
            {},
            {"queried_types": [], "permission_denied_types": ["DKC", "CTL1"], "alerts": []},
        )
    )
    assert denied_default[0].state == State.OK
    assert "HTTP 403" in denied_default[0].summary

    denied_warn = list(
        system_alerts.check_alerts(
            {"state_permission_denied": 1},
            {"queried_types": [], "permission_denied_types": ["DKC", "CTL1"], "alerts": []},
        )
    )
    assert denied_warn[0].state == State.WARN

    # Backup module summary surfaces remaining battery life % + metric, and respects optional thresholds
    bkm_res = list(hardware.check_bkmfs("BKM-1", {}, comp_sec))
    assert any(hasattr(r, "summary") and "Battery life: 35%" in r.summary and r.state == State.OK for r in bkm_res)
    bkm_metrics = [r for r in bkm_res if hasattr(r, "name") and r.name == "hitachi_vsp_rest_battery_life"]
    assert len(bkm_metrics) == 1 and bkm_metrics[0].value == 35.0

    bkm_warn = list(
        hardware.check_bkmfs(
            "BKM-1",
            {"battery_life_lower": ("fixed", (40.0, 20.0))},
            comp_sec,
        )
    )
    assert any(hasattr(r, "state") and r.state == State.WARN for r in bkm_warn)

    bkm_crit = list(
        hardware.check_bkmfs(
            "BKM-1",
            {"battery_life_lower": ("fixed", (50.0, 40.0))},
            comp_sec,
        )
    )
    assert any(hasattr(r, "state") and r.state == State.CRIT for r in bkm_crit)


def test_auto_failover_peer_cache_security_and_lifecycle(tmp_path: pathlib.Path) -> None:
    lock_dir = str(tmp_path)

    # Learns ctl2Ip when primary is ctl1Ip
    agent_hitachi_vsp_rest._save_learned_peer_host(
        lock_dir,
        "10.10.0.1",
        {"ctl1Ip": "10.10.0.1", "ctl2Ip": "10.10.0.2"},
    )
    assert agent_hitachi_vsp_rest._load_learned_peer_host(lock_dir) == "10.10.0.2"

    # Learns ctl1Ip when primary is ctl2Ip
    agent_hitachi_vsp_rest._save_learned_peer_host(
        lock_dir,
        "10.10.0.2",
        {"ctl1Ip": "10.10.0.1", "ctl2Ip": "10.10.0.2"},
    )
    assert agent_hitachi_vsp_rest._load_learned_peer_host(lock_dir) == "10.10.0.1"

    # Rejects expired peer cache entries
    peer_file = tmp_path / "peer.json"
    peer_file.write_text(json.dumps({"peer_ip": "10.10.0.2", "ts": 1}), encoding="utf-8")
    assert agent_hitachi_vsp_rest._load_learned_peer_host(lock_dir) is None

    # Rejects loopback / link-local peer entries even if written to cache
    peer_file.write_text(json.dumps({"peer_ip": "127.0.0.1", "ts": int(10**10)}), encoding="utf-8")
    assert agent_hitachi_vsp_rest._load_learned_peer_host(lock_dir) is None

    # Rejects symlink at peer.json (O_NOFOLLOW)
    target = tmp_path / "other.json"
    target.write_text(json.dumps({"peer_ip": "10.10.0.2", "ts": int(10**10)}), encoding="utf-8")
    peer_file.unlink()
    peer_file.symlink_to(target)
    assert agent_hitachi_vsp_rest._load_learned_peer_host(lock_dir) is None

    # Does NOT save ctl1Ip as peer of a DNS-named primary when ctl2Ip is absent
    dns_dir = tmp_path / "dns_case"
    dns_dir.mkdir()
    agent_hitachi_vsp_rest._save_learned_peer_host(
        str(dns_dir),
        "vsp-g350-ctl1.example.local",
        {"ctl1Ip": "10.10.0.1"},
    )
    assert agent_hitachi_vsp_rest._load_learned_peer_host(str(dns_dir)) is None

    # CLI flag --auto-failover defaults to False and can be opted in
    parsed_default = agent_hitachi_vsp_rest._parse_args(["10.10.0.1", "--username", "u", "--password", "p"])
    assert parsed_default.auto_failover is False
    parsed_enabled = agent_hitachi_vsp_rest._parse_args(
        ["10.10.0.1", "--username", "u", "--password", "p", "--auto-failover"]
    )
    assert parsed_enabled.auto_failover is True


def test_alerts_403_short_circuit_avoids_redundant_http_calls() -> None:
    class _Fake403Client:
        active_api_mode = "classic"
        budget_exhausted = False
        last_status_code = 0

        def __init__(self) -> None:
            self.calls = 0

        def get(self, rel_path: str, *, params: Any = None, optional: bool = False) -> Any:
            self.calls += 1
            self.last_status_code = 403
            return None

    client = _Fake403Client()
    res = agent_hitachi_vsp_rest._fetch_alerts(client, ("CTL1", "CTL2", "DKC", "DKU"))  # type: ignore[arg-type]
    assert client.calls == 1, "HTTP 403 on /alerts should short-circuit after the first call"
    assert res["permission_denied_types"] == ["CTL1", "CTL2", "DKC", "DKU"]
    assert res["queried_types"] == []


def test_real_vsp_one_b26_b28_dkcs_nesting_schema(hitachi_sim_server: Any) -> None:
    from profiles import StorageProfile

    port, sim_mod = hitachi_sim_server
    sim_mod.profile = StorageProfile("vsp_one_b28", "healthy")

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
                "--sections",
                "system,components,drives,alerts,ports",
                "--fetch-port-logins",
            ]
        )
    assert rc == 0
    assert len(sim_mod.active_sessions) == 0

    raw_sections: dict[str, Any] = {}
    cur = None
    lines: list[str] = []
    for ln in buf.getvalue().splitlines():
        if ln.startswith("<<<") and ln.endswith(">>>"):
            if cur:
                raw_sections[cur] = json.loads("\n".join(lines))
            cur = ln[3:-3].split(":")[0]
            lines = []
        elif cur and ln.strip():
            lines.append(ln)
    if cur:
        raw_sections[cur] = json.loads("\n".join(lines))

    sys_sec = raw_sections["hitachi_vsp_rest_system"]
    assert sys_sec["powerConsumption"] == 620
    assert sys_sec["ctlLocation"] == "CTL01"
    assert sys_sec["upsMode"] == "Standard Mode"

    comp_sec = hardware.parse_components([[json.dumps(raw_sections["hitachi_vsp_rest_components"])]])
    assert sorted(comp_sec["ctls"].keys()) == ["CTL01", "CTL02"]
    assert sorted(comp_sec["psus"].keys()) == ["DKCPS01", "DKCPS02"]
    assert sorted(comp_sec["bkmfs"].keys()) == ["BKM-01", "BKM-02"]
    assert sorted(comp_sec["boxes"].keys()) == ["DB-00"]
    assert len(comp_sec["fans"]) == 4
    assert len(comp_sec["sfps"]) == 4

    ctl1_res = list(hardware.check_controllers("CTL01", comp_sec))
    assert ctl1_res[0].state == State.OK
    assert "CHB-01A" in ctl1_res[0].details
    assert "CTL01 CMG0" in ctl1_res[0].details
    assert "CFM-01" in ctl1_res[0].details

    ctl2_res = list(hardware.check_controllers("CTL02", comp_sec))
    assert "CHB-02A" in ctl2_res[0].details
    assert "CFM-02" in ctl2_res[0].details

    # Ports with logins work smoothly on VSP One and enrich hostGroupName + hostMode via /host-groups
    port_sec = ports.parse_ports([[json.dumps(raw_sections["hitachi_vsp_rest_ports"])]])
    assert "CL1-A" in port_sec and "logins" in port_sec["CL1-A"]
    first_login = port_sec["CL1-A"]["logins"][0]
    assert first_login["hostGroupName"] == "esxi-cluster01"
    assert first_login["hostMode"] == "VMWARE_EX"

    port_res = list(ports.check_ports("CL1-A", {"expected_logged_in": 2}, port_sec))
    assert "esxi-cluster01 (CL1-A,1)" in port_res[0].details
    assert "Mode: VMWARE_EX" in port_res[0].details

    login_res = list(
        ports.check_host_logins("CL1-A esxi01 (C05076087D5A0012)", {"state_logged_out": 2}, port_sec)
    )
    assert login_res[0].state == State.OK
    assert "esxi-cluster01 (CL1-A,1)" in login_res[0].summary
    assert "Host Mode: VMWARE_EX" in login_res[0].details

    # Inventory tracks logged-in WWNs, nicknames, resolved host groups, and online/offline state
    inv_rows = list(inventory.inventory_hitachi_vsp_rest({"model": "VSP One B28"}, None, None, port_sec))
    login_inv_rows = [r for r in inv_rows if getattr(r, "path", None) == ["hardware", "storage", "host_logins"]]
    assert len(login_inv_rows) == 3
    cl1a_row = next(
        r for r in login_inv_rows if r.key_columns == {"port_id": "CL1-A", "initiator": "C05076087D5A0012"}
    )
    assert cl1a_row.inventory_columns["nickname"] == "esxi01"
    assert cl1a_row.inventory_columns["host_group"] == "esxi-cluster01"
    assert cl1a_row.inventory_columns["host_group_id"] == "CL1-A,1"
    assert cl1a_row.inventory_columns["host_mode"] == "VMWARE_EX"
    assert cl1a_row.status_columns["state"] == "Online"


def test_optional_get_handles_urllib3_streaming_errors_and_budget() -> None:
    import urllib3

    client = agent_hitachi_vsp_rest.HitachiVSPRESTClient(
        host="127.0.0.1",
        username="monitoring",
        password="secret",
        verify_ssl=False,
    )
    client.storage_device_id = "836000000001"

    class _RaisingStreamRaw:
        def __init__(self, exc: Exception) -> None:
            self._exc = exc

        def stream(self, _chunk_size: int, decode_content: bool = False) -> Any:
            raise self._exc
            yield b""  # pragma: no cover

    class _CtxResp:
        def __init__(self, exc: Exception) -> None:
            self.status_code = 200
            self.headers: dict[str, str] = {}
            self.raw = _RaisingStreamRaw(exc)
            self._content_consumed = False

        def __enter__(self) -> _CtxResp:
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

    # ReadTimeoutError / ProtocolError during body streaming must return None for optional=True
    for stream_exc in (
        urllib3.exceptions.ReadTimeoutError(None, "https://127.0.0.1/ports", "Read timed out."),  # type: ignore[arg-type]
        urllib3.exceptions.ProtocolError("Connection broken"),
        TimeoutError("timed out"),
    ):
        client.session.get = lambda *_a, _e=stream_exc, **_kw: _CtxResp(_e)  # type: ignore[method-assign]
        assert client.get("ports", params={"detailInfoType": "logins"}, optional=True) is None
        with pytest.raises(type(stream_exc)):
            client.get("ports", optional=False)

    # Budget exhaustion during streaming marks budget_exhausted and returns None when optional=True
    client.deadline = client.start_mono - 1.0
    client.session.get = lambda *_a, **_kw: _CtxResp(RuntimeError("unused"))  # type: ignore[method-assign]
    assert client.get("ports", optional=True) is None
    assert client.budget_exhausted is True


def test_host_logins_unknown_when_login_data_missing_and_artifact_suppression(tmp_path: pathlib.Path) -> None:
    # 1. Timeout fallback to GET /ports omits 'logins' -> host login checks must report UNKNOWN, not false CRIT
    port_sec_no_logins = ports.parse_ports(
        [[json.dumps([{"portId": "CL1-A", "portType": "FIBRE", "portSpeed": "32G"}])]]
    )
    res_unknown = list(
        ports.check_host_logins("CL1-A esxi01 (10000000c9990001)", {"state_logged_out": 2}, port_sec_no_logins)
    )
    assert len(res_unknown) == 1
    assert res_unknown[0].state == State.UNKNOWN
    assert "not available" in res_unknown[0].summary

    # When 'logins' IS present but empty, missing initiator still triggers configured CRIT
    port_sec_empty_logins = ports.parse_ports(
        [[json.dumps([{"portId": "CL1-A", "portType": "FIBRE", "portSpeed": "32G", "logins": []}])]]
    )
    res_crit = list(
        ports.check_host_logins("CL1-A esxi01 (10000000c9990001)", {"state_logged_out": 2}, port_sec_empty_logins)
    )
    assert len(res_crit) == 1
    assert res_crit[0].state == State.CRIT

    # 2. Multi-drive-box relative PSU names must not collide/drop & chbId fallback maps to CTL2
    norm_comp = agent_hitachi_vsp_rest._normalize_components(
        {
            "ctls": [{"location": "CTL1", "status": "Normal"}, {"location": "CTL2", "status": "Normal"}],
            "chbs": [{"chbId": "CHB-2A", "status": "Normal", "type": "32G FC"}],
            "driveBoxes": [
                {"location": "DB-00", "led": "OFF", "dbps": [{"location": "DBPS1", "status": "Normal"}]},
                {"location": "DB-01", "led": "OFF", "dbps": [{"location": "DBPS1", "status": "Normal"}]},
            ],
        }
    )
    psu_locs = sorted(p["location"] for p in norm_comp["psus"])
    assert psu_locs == ["DB-01 DBPS1", "DBPS1"]
    ctl2 = next(c for c in norm_comp["ctls"] if c["location"] == "CTL2")
    assert any(b.get("chbId") == "CHB-2A" for b in ctl2.get("chbs", []))

    # 3. Peer cache rejects bool and NaN timestamps
    peer_file = tmp_path / "peer.json"
    peer_file.write_text('{"peer_ip": "10.10.0.2", "ts": true}', encoding="utf-8")
    assert agent_hitachi_vsp_rest._load_learned_peer_host(str(tmp_path)) is None
    peer_file.write_text('{"peer_ip": "10.10.0.2", "ts": NaN}', encoding="utf-8")
    assert agent_hitachi_vsp_rest._load_learned_peer_host(str(tmp_path)) is None

    # 4. Empty / dash / 0 RPM artifacts are suppressed cleanly in details
    drv_sec = drives.parse_drives(
        [[json.dumps([{"driveLocationId": "0-0", "status": "NML", "usageType": "DATA", "totalCapacity": "-", "driveSpeed": 0}])]]
    )
    drv_res = list(drives.check_drives_individual("0-0", drv_sec))
    assert "0 RPM" not in drv_res[0].details
    assert "- GB" not in drv_res[0].details

    ctl_sec = hardware.parse_components(
        [[json.dumps({"ctls": [{"location": "CTL1", "status": "Normal", "temperature": "", "charge": "-", "cacheMemories": [{"location": "CMG0", "status": "Normal", "cacheSize": "-"}]}]})]]
    )
    ctl_res = list(hardware.check_controllers("CTL1", ctl_sec))
    assert "°C" not in ctl_res[0].details
    assert "%" not in ctl_res[0].details
    assert "- GB" not in ctl_res[0].details


# ---------------------------------------------------------------------------
# 4. Manifest, Checkman, Permissions & License Header Compliance
# ---------------------------------------------------------------------------
def test_manifest_completeness_permissions_and_headers() -> None:
    manifest = ast.literal_eval(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert manifest["name"] == "hitachi_vsp_rest"
    assert manifest["version"] == "1.0.0"
    assert manifest["download_url"] == "https://github.com/DerKarol-dev/cmk_hitachi_vsp_rest"
    assert set(manifest["files"]) == {"cmk_addons_plugins"}

    listed = set(manifest["files"]["cmk_addons_plugins"])
    actual = {
        p.relative_to(REPO_ROOT / "plugin").as_posix()
        for p in PLUGIN_DIR.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts and not p.name.endswith(".pyc")
    }
    assert listed == actual

    checkman_files = [f for f in listed if "/checkman/" in f]
    assert len(checkman_files) == 13

    libexec = PLUGIN_DIR / "libexec" / "agent_hitachi_vsp_rest"
    mode = os.stat(libexec).st_mode
    assert bool(mode & stat.S_IXUSR), "Special agent entrypoint must be executable"

    # Every packaged Python/script file must carry GPLv2 SPDX header
    for rel in sorted(listed):
        if "/checkman/" in rel:
            continue
        content = (REPO_ROOT / "plugin" / rel).read_text(encoding="utf-8")
        assert "Copyright (C) 2026 DerKarol" in content, f"Missing copyright header in {rel}"
        assert "SPDX-License-Identifier: GPL-2.0-or-later" in content, f"Missing SPDX header in {rel}"
