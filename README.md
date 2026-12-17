# Checkmk Plugin Hitachi VSP REST-API Hardware & SIM Monitoring (`hitachi_vsp_rest`)

[![CI](https://github.com/DerKarol-dev/cmk_hitachi_vsp_rest/actions/workflows/ci.yml/badge.svg)](https://github.com/DerKarol-dev/cmk_hitachi_vsp_rest/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/DerKarol-dev/cmk_hitachi_vsp_rest)](https://github.com/DerKarol-dev/cmk_hitachi_vsp_rest/releases)
[![License: GPL v2](https://img.shields.io/badge/License-GPL_v2-blue.svg)](LICENSE)

Modern Checkmk 2.3+ Extension Package (`.mkp`) for monitoring **Hitachi Virtual Storage Platform** hardware health, SIM alerts (Service Information Messages), and optional FC/Host port logins & management reachability via the native REST API — **no raidcom/CCI server and no SNMP required**.

### Supported Hitachi VSP Platforms

| Platform Family | REST API Connection | Default Port | Notes |
| --- | --- | --- | --- |
| **VSP G350 / G370 / G700 / G900** | Native embedded GUM (`/ConfigurationManager/v1`) | `443` | Direct to CTL1/CTL2, no external CM needed |
| **VSP E590 / E790 / E990** | Native embedded GUM (`/ConfigurationManager/v1`) | `443` | Direct to CTL1/CTL2, automatic drive field normalization |
| **VSP One Block (B24 / B26 / B28)** | Native embedded (`/ConfigurationManager/v1` with `dkcs[]` normalization & automatic `/simple/v1` fallback) | `443` | Supports `Storage Administrator (View Only)` + `All Resource Groups` |
| **VSP G200 / G400 / G600 / G800 / G1000 / G1500 / F1500 / VSP 5000 / 5600** | External Hitachi Ops Center API Configuration Manager (`/ConfigurationManager/v1`) | `23451` | Set TCP Port `23451` and optional `Storage Device ID` (e.g. `800000xxxxxx` / `832000xxxxxx`) |

- **Package Name:** `hitachi_vsp_rest`
- **Title:** `Hitachi VSP REST-API Hardware & SIM Monitoring`
- **Author:** DerKarol
- **Version:** `1.0.0`
- **Minimum Checkmk Version:** `2.3.0` (tested on Checkmk **2.3** and **2.5**; compatible with Raw/Community, Enterprise/Pro, and Cloud/Ultimate editions)
- **Namespace:** `local/lib/python3/cmk_addons/plugins/hitachi_vsp_rest/`
- **Repository:** <https://github.com/DerKarol-dev/cmk_hitachi_vsp_rest>
- **License:** GNU General Public License v2 ([LICENSE](LICENSE))

---

## Screenshot

![Hitachi VSP G350 monitored in Checkmk 2.5 via hitachi_vsp_rest](docs/screenshots/G350_allgreen.png)

---

## Highlights

- **Unified Multi-Generation REST Support:** Works seamlessly across classic `/ConfigurationManager/v1` and **VSP One Block `/ConfigurationManager/simple/v1`** (auto-detected by default via `api_mode=auto`) with clean session lifecycle (`POST .../sessions` → `Session` token → guaranteed `DELETE .../sessions/{sessionId}`, even on `SIGTERM`/`SIGINT`).
- **Automatic CTL1 → CTL2 Controller Failover:** Configure an optional secondary controller (CTL2) in the rule **or** opt into **Automatic CTL1 -> CTL2 failover via API-discovered peer IP** (caches the API-reported `ctl2Ip` inside Checkmk's site cache so a single WATO rule without static controller IPs can fail over automatically). If CTL1 is unreachable, the agent fails over automatically and raises a configurable state (default `WARN`) on the `Storage System` service.
- **Controller-Safe Concurrency & Runtime Budget:** Inter-process `flock` slot limiter caps concurrent REST sessions to 1–3 per storage array alongside a global runtime budget (`--max-runtime`) and hard 5-second logout deadline.
- **Comprehensive SIM Alert Monitoring:** Polls `CTL1`, `CTL2`, `DKC`, and `DKU` alert categories (or VSP One `simple/v1/objects/alerts`) with pagination, deduplication, configurable severity mapping (`Acute`, `Serious`, `Moderate`, `Service`), hex/decimal SIM reference code ignore list, and possible failure parts.
- **Flexible Physical Drive Monitoring:** Compact single `Drives` summary service by default (natural slot sorting, severity prioritization, and minimum healthy hot-spare thresholds) or optional individual `Drive <slot>` services.
- **Optional FC/Host Ports & Individual Host-Login Monitoring *(disabled by default)*:** Enable the `ports` section to monitor FC/iSCSI/NVMe ports (WWN, speed, attributes, active login counts) and optionally opt into per-host `Storage Host Login` services that alert immediately when an online host initiator goes offline.
- **Optional Management TCP Reachability Probe *(disabled by default)*:** Actively verify TCP connectivity to `CTL1`, `CTL2`, and/or `SVP` (pure Python `socket.create_connection`, configurable port & timeout, latency graphing) to catch broken standby controller or SVP management links before a failover happens.
- **Enterprise-Ready Security:** Checkmk Password Store support (`--password-id` with path jail + `O_NOFOLLOW`/`fstat` hardening), TLS 1.2+ certificate verification using Checkmk's site CA bundle, `trust_env=False`, payload/streaming decompression-bomb guards, and active credential/token redaction. See [SECURITY.md](SECURITY.md) for details.

---

## Installation & Setup

1. Download `hitachi_vsp_rest-1.0.0.mkp` from [GitHub Releases](https://github.com/DerKarol-dev/cmk_hitachi_vsp_rest/releases) (or the Checkmk Exchange).
2. Install and enable the package via **Setup → Maintenance → Extension packages** (or CLI: `mkp add hitachi_vsp_rest-1.0.0.mkp && mkp enable hitachi_vsp_rest 1.0.0`).
3. Create a dedicated **read-only** REST API user on your Hitachi VSP storage system:
   - Role: **`Storage Administrator (View Only)`**
   - Resource Groups: assign **`All Resource Groups`** (required on VSP One Block and E-series so read-only queries succeed without write permissions).
   - Store the password in the **Checkmk Password Store**.
4. Create a rule under **Setup → Agents → Other integrations → Hitachi VSP REST API (Hardware & SIMs)**:
   - **Important:** Always restrict the rule under **Conditions** (*Explicit hosts*, a dedicated *Folder*, or *Host tags/labels*) to your Hitachi VSP hosts! Without a host condition, Checkmk applies the special agent to all hosts in the folder and replaces the standard Checkmk agent.
   - **Port & API Flavor:** Leave TCP Port at **`443`** and API flavor at **`Auto-detect`** for embedded GUM / VSP One Block arrays. For **VSP G200–G800 / G1000 / G1500 / F1500 / VSP 5000 / 5600** behind an external Ops Center API Configuration Manager, set **Primary controller hostname / IP override** to your Configuration Manager server, set TCP Port to **`23451`**, and enter the **Explicit Storage Device ID** of the target array.
   - **Failover & Single-Rule Setup:** Optionally configure a static **Secondary controller hostname / IP for failover (CTL2)**, or enable **Automatic CTL1 -> CTL2 failover via API-discovered peer IP** so a single WATO rule (with one read-only user across all embedded VSP models, zero static IPs in the rule) automatically learns `ctl2Ip` from the REST API and fails over if CTL1 goes down. On **VSP One Block**, simply point the host at the **Cluster IP** (the array already floats it between CTL01 and CTL02). *Tip:* If you monitor via CTL1 + auto-failover, set Checkmk's **Host check command** to *"Use the status of the service: `Check_MK`"* so a failed CTL1 does not mark the entire storage host `DOWN` while CTL2 is still answering!
   - **Optional Features (disabled by default):**
     - Tick **`FC / Host Ports (optional, disabled by default)`** under *Hardware & SIM sections to fetch* if you want FC/iSCSI/NVMe port services. Additionally enable **`Fetch per-port host login status (?detailInfoType=logins, optional)`** to resolve host group names/modes (via `/host-groups`) and populate `hardware.storage.host_logins` in HW/SW Inventory (and optionally enable individual `Storage Host Login` services in *Hitachi VSP REST FC / Host Port & Host Login Discovery*).
     - Tick **`Verify controller / SVP management TCP reachability`** if your CTL1/CTL2/SVP management IPs are routable from Checkmk and you want active TCP reachability + latency checks.
   - **TLS & Internal CAs:** Certificate verification (`verify_ssl=True`) and minimum **TLS 1.2** (`tls12`) are enabled by default and automatically trust CAs configured under **Setup → General → Global Settings → Trusted certificate authorities for SSL**.
5. On your Hitachi VSP hosts, set **Checkmk agent / API integrations** to **`Configured API integrations, no Checkmk agent`** (and **SNMP** to **`No SNMP`**).
6. Run **Service discovery** and activate changes.

---

## Monitored Services & Rulesets (13 Check Plugins + HW/SW Inventory)

| Service | Plugin Name | Default | Key Details | Ruleset |
| --- | --- | --- | --- | --- |
| `Storage System` | `hitachi_vsp_rest_system` | On | Model, S/N, Storage Device ID, microcode, API mode, active GUM (`ctlLocation`), system power consumption (W + graph), UPS mode, VSP One `health-status`, CTL1 → CTL2 failover | *Hitachi VSP REST Storage System* |
| `SIM Alerts` | `hitachi_vsp_rest_alerts` | On | Active SIM alerts across `CTL1`/`CTL2`/`DKC`/`DKU` (or VSP One), severity counts, hex/dec codes, ignore list, graceful HTTP 403 (`KART40056-E`) handling | *Hitachi VSP REST SIM Alerts* |
| `Controller <loc>` | `hitachi_vsp_rest_controllers` | On | Controller board state, temp, backup charge (%), rolled-up Channel Boards (`CHB`), Cache Memories (`CMG`), and Cache Flash (`CFM`) | *Hardware Component Discovery* |
| `PSU <loc>` | `hitachi_vsp_rest_psus` | On | PSU operational state (`dkcpss`/`psus`/`dbps`) and input power status across DKC & Drive Boxes | *Hardware Component Discovery* |
| `Fan <loc>` | `hitachi_vsp_rest_fans` | On | Cooling fan module state (`FAN-10`/`FAN-010`, ...) across DKC & Drive Boxes | *Hardware Component Discovery* |
| `Backup Module <loc>` | `hitachi_vsp_rest_bkmfs` | On | Cache backup modules (`BKM-1`/`BKM-01`), cache flash (`ACLF`), battery pack status & remaining life (% + graph) | *Backup Modules / Batteries* & *Hardware Component Discovery* |
| `Drive Box <loc>` | `hitachi_vsp_rest_boxes` | On | Controller chassis & drive boxes (`driveBoxes` incl. `led: OFF/ON`, `DKU`/`ENC`) | *Hardware Component Discovery* |
| `SFP Transceivers` | `hitachi_vsp_rest_sfps` | On | Compact summary across all SFPs reported in `/components/instance` (`portId`, status, type, 32/64 Gbps speed, `Available (Connected)`) | — |
| `Drives` | `hitachi_vsp_rest_drives_summary` | On *(default)* | Total/healthy (`NML`), `DATA`, `SPARE`, `FREE` counts, affected slots, min healthy hot-spares | *Physical Drives Summary* & *Physical Drive Discovery* |
| `Drive <slot>` | `hitachi_vsp_rest_drives_individual` | Opt-in | Per-drive status, usage, media type, parity group/pool, capacity, RPM, S/N, firmware | *Physical Drive Discovery* |
| `FC Port <id>` | `hitachi_vsp_rest_ports` | Opt-in *(off)* | Port type (`FIBRE`/`ISCSI`/`NVME_TCP`), speed, WWN, attributes, optional active host login count (`fetch_port_logins`) | *Hitachi VSP REST FC / Host Ports* & *Port & Host Login Discovery* |
| `Storage Host Login <port> <host>` | `hitachi_vsp_rest_host_logins` | Opt-in *(off)* | Individual host initiator online/offline state (`isLoggedIn`, requires `fetch_port_logins`) | *Hitachi VSP REST Storage Host Logins* & *Port & Host Login Discovery* |
| `Management Reachability <target>` | `hitachi_vsp_rest_mgmt_reachability` | Opt-in *(off)* | Active TCP connect check & latency graph for `CTL1`, `CTL2`, and/or `SVP` | *Hitachi VSP REST Management Reachability* |

- **HW/SW Inventory (`hitachi_vsp_rest`):** Populates `hardware.system`, `software.os` (Hitachi SVOS RF microcode), `hardware.components.modules` (controllers), `hardware.components.chassis` (drive boxes), `hardware.storage.disks` (physical drives), `hardware.storage.ports` (when the optional `ports` section is enabled), and `hardware.storage.host_logins` (WWN, nickname, resolved host group name/ID, host mode, and online/offline state when `fetch_port_logins` is enabled).

---

## Local Testing & Development

The repository includes a standalone unit/security test suite, a pure-Python Hitachi VSP REST-API HTTPS simulator under [`simulator/`](simulator/) (profiles: `vsp_g350`, `vsp_e590`, `vsp_one_b28`, `vsp_one_simple`), and a static/MKP security audit script under [`env/security_test.sh`](env/security_test.sh):

```bash
# Run lint, unit, security & live HTTPS simulator tests (no Checkmk installation required)
ruff check plugin simulator tests
pytest -v

# Start a standalone Hitachi VSP HTTPS simulator locally (default: https://0.0.0.0:8443)
SIM_PROFILE=vsp_g350 python3 simulator/app.py

# Switch simulator scenario live (healthy | degraded | critical)
curl -sk -X POST https://127.0.0.1:8443/_sim/scenario -d '{"scenario":"critical"}'
curl -sk https://127.0.0.1:8443/_sim/status

# Run static & MKP security audit suite (after building dist/hitachi_vsp_rest-1.0.0.mkp)
./env/security_test.sh
```

---

## Contributing & Changelog

- See [CHANGELOG.md](CHANGELOG.md) for version history.
- Found a bug or want to request support for another Hitachi VSP model/firmware payload? Please open an issue via [GitHub Issues](https://github.com/DerKarol-dev/cmk_hitachi_vsp_rest/issues).
- For security vulnerabilities, please follow [SECURITY.md](SECURITY.md).
