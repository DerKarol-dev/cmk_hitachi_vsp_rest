# Checkmk Exchange Upload Guide (`hitachi_vsp_rest`)

This document contains the ready-to-paste metadata, Markdown description, release notes, and pre-upload checklist for publishing **`hitachi_vsp_rest`** on the [Checkmk Exchange](https://exchange.checkmk.com).

---

## Exchange Metadata Fields

- **Package file:** `dist/hitachi_vsp_rest-1.0.0.mkp`
- **Package name:** `hitachi_vsp_rest`
- **Title:** `Hitachi VSP REST-API Hardware & SIM Monitoring`
- **Version:** `1.0.0`
- **Minimum Checkmk Version:** `2.3.0` (tested on Checkmk 2.3 and 2.5 — all editions)
- **Usable until:** *(empty / `None`)*
- **Author:** `DerKarol`
- **License:** `GPLv2`
- **Category / Class:** `Storage` (or `Hardware`)
- **Project / Source URL:** `https://github.com/DerKarol-dev/cmk_hitachi_vsp_rest`
- **Dependencies:** None (uses only standard Checkmk Python libraries: `requests`, `urllib3`, `pydantic`)
- **Short Summary:**
  > Native Hitachi VSP (G350 / G370 / G700 / G900 / E590 / E790 / E990 / VSP One Block B24 / B26 / B28, plus G1500 / 5000 via Configuration Manager) hardware health, SIM alert, and optional FC/Host port & management reachability monitoring via REST API — no raidcom/CCI and no SNMP required.

---

## Exchange Description (Copy & Paste Markdown)

```markdown
# Hitachi VSP REST-API Hardware & SIM Monitoring (`hitachi_vsp_rest`)

Modern Checkmk 2.3+ extension package for monitoring **Hitachi Virtual Storage Platform** hardware health, SIM alerts (Service Information Messages), and optional FC/Host port logins & management reachability via the native REST API — **no raidcom/CCI server and no SNMP required**.

Supports **VSP G350 / G370 / G700 / G900**, **VSP E590 / E790 / E990**, and **VSP One Block (B24 / B26 / B28)** directly on the embedded controller REST API (`/ConfigurationManager/v1` with automatic fallback to `/ConfigurationManager/simple/v1`), as well as **VSP G200 / G400 / G600 / G800 / G1000 / G1500 / F1500 / VSP 5000** via an external Hitachi Ops Center API Configuration Manager (port `23451`).

Built with Checkmk's modern APIs (`cmk.agent_based.v2`, `cmk.rulesets.v1`, `cmk.server_side_calls.v1`, `cmk.graphing.v1`) for **Checkmk 2.3, 2.4, and 2.5** (Raw/Community, Enterprise/Pro, and Cloud/Ultimate editions) without any external Python dependencies.

## Key Features

- **Unified Multi-Generation REST API:** Supports both classic `/ConfigurationManager/v1` and **VSP One Block `/ConfigurationManager/simple/v1`** (auto-detected by default) with clean session lifecycle (`POST .../sessions` → `Session` token → guaranteed `DELETE .../sessions/{sessionId}`, even on `SIGTERM`/`SIGINT`).
- **Automatic CTL1 to CTL2 Controller Failover:** Optional static secondary controller (CTL2) or opt-in auto-learned CTL2 peer cache (enabling a single WATO rule without static controller IPs), with configurable monitoring state (default `WARN`) and primary error reporting on the `Storage System` service.
- **Controller-Safe Concurrency & Runtime Budget:** Inter-process `flock` slot limiter caps concurrent REST sessions to 1–3 per storage array alongside a global runtime budget (`--max-runtime`) and a hard 5-second logout deadline.
- **Full SIM Alert Monitoring:** Queries `CTL1`, `CTL2`, `DKC`, and `DKU` alert locations (or VSP One `simple/v1/objects/alerts`) with pagination, deduplication, configurable severity mapping (`Acute`, `Serious`, `Moderate`, `Service`), hex/decimal SIM reference code ignore list, and possible failure parts.
- **Compact or Individual Physical Drive Monitoring:** Single `Drives` summary service by default (severity-prioritized issues in natural slot order plus configurable minimum healthy hot-spare thresholds) or optional individual per-drive services.
- **Optional FC / Host Ports & Per-Host Login Checks *(disabled by default)*:** Opt into monitoring FC/iSCSI/NVMe ports (WWN, speed, attributes, logged-in host count graph) and optionally individual host initiator login services that alert when an online host path goes offline.
- **Optional Management TCP Reachability Probe *(disabled by default)*:** Actively verify TCP connectivity and latency to `CTL1`, `CTL2`, and/or `SVP` on a configurable port (default `443`) to catch standby controller or SVP management LAN failures before failover occurs.
- **Security Hardened:** Checkmk Password Store support (zero plaintext credentials in `cmk -D`), TLS 1.2+ certificate verification using Checkmk's site CA bundle, `trust_env=False`, strict payload/decompression-bomb guards, and active credential/token redaction.

## Monitored Services (13 Check Plugins + HW/SW Inventory)

| Service | Details |
| --- | --- |
| **Storage System** | Model, serial number, Storage Device ID, DKC/SVOS microcode, API mode, active controller (`ctlLocation`), system power consumption (W + graph), UPS mode, VSP One `health-status`, CTL1 to CTL2 failover state |
| **SIM Alerts** | Active Service Information Messages across `CTL1`, `CTL2`, `DKC`, `DKU` (or VSP One) with severity mapping, hex/decimal ignore list, graceful HTTP 403 handling, and possible failure parts |
| **Controller** | Controller board health, temperature status, backup charge (%), and rolled-up `CHB`, `CMG` cache, and `CFM` cache flash modules |
| **PSU** | Power supply operational state (`dkcpss`, `psus`, `dbps`) and input power status across DKC and drive boxes |
| **Fan** | Cooling fan module state across DKC and drive boxes |
| **Backup Module** | Cache backup modules (`BKM-1`/`BKM-01`), cache flash (`ACLF`), and internal battery pack status and remaining life (% + graph + optional lower thresholds) |
| **Drive Box** | Controller chassis and drive boxes (`driveBoxes` with `led` normalization, `DKU`/`ENC`) |
| **SFP Transceivers** | Compact summary across all SFP transceivers reported under `/components/instance` (status, type, 32/64 Gbps speed, `portCondition`) |
| **Drives** *(default summary mode)* | Total, healthy (`NML`), `DATA`, `SPARE`, and `FREE` counts, affected drive summary in natural slot order, and minimum healthy hot-spare alerting |
| **Drive** *(opt-in per-drive mode)* | Individual physical drive status, usage type, media type, parity group/pool, capacity, speed, serial number, and firmware |
| **FC Port** *(opt-in, off by default)* | Fibre Channel / iSCSI / NVMe port speed, WWN, attributes, optional active host login count (`fetch_port_logins`), and resolved host group names/modes via `/host-groups` |
| **Storage Host Login** *(opt-in, off by default)* | Per-host initiator login status (with resolved host group name and host mode) alerting when an online host WWN goes offline on a storage port |
| **Management Reachability** *(opt-in, off by default)* | Active TCP connect check and latency graph for `CTL1`, `CTL2`, and/or `SVP` |
| **HW/SW Inventory** | Populates `hardware.system`, `software.os`, `hardware.components.modules`, `hardware.components.chassis`, `hardware.storage.disks`, optional `hardware.storage.ports`, and optional `hardware.storage.host_logins` (WWN/host group tracking) |

## Quick Setup

1. Install and enable the `.mkp` package via **Setup → Maintenance → Extension packages** (or `mkp add` / `mkp enable`).
2. Create a dedicated **read-only** REST API account on your Hitachi VSP system with role `Storage Administrator (View Only)` assigned to `All Resource Groups` (required on VSP One Block and E-series) and store its password in the **Checkmk Password Store**.
3. Configure **Setup → Agents → Other integrations → Hitachi VSP REST API (Hardware & SIMs)**:
   - **Important:** Always restrict the rule under **Conditions** (explicit hosts, dedicated folder, or host tags/labels) to your Hitachi VSP hosts!
   - Leave Port at `443` and API flavor at `Auto-detect` for embedded GUM / VSP One Block arrays; for VSP G200–G800 / G1000 / G1500 / F1500 / VSP 5000 / 5600 via Ops Center Configuration Manager, set **Primary controller hostname / IP override** to your Configuration Manager server, TCP Port to `23451`, and enter the array's **Explicit Storage Device ID**.
   - Keep **SSL certificate verification** and **TLS 1.2 or newer** enabled in production (automatically trusts CAs configured in Checkmk Global Settings).
   - Optionally configure static or auto-learned CTL2 failover, opt-in FC/Host port & host-login checks (with host group name resolution and HW/SW Inventory tracking), or management TCP reachability probing.
4. On your Hitachi VSP hosts, set **Checkmk agent / API integrations** to **Configured API integrations, no Checkmk agent** and **SNMP** to **No SNMP**.
5. Run **Service discovery** and activate changes.

## Source Code, Lab & Issues

- **GitHub Repository:** https://github.com/DerKarol-dev/cmk_hitachi_vsp_rest
- **Bug Reports & Feature Requests:** https://github.com/DerKarol-dev/cmk_hitachi_vsp_rest/issues
- **Security Policy:** https://github.com/DerKarol-dev/cmk_hitachi_vsp_rest/blob/main/SECURITY.md
```

---

## Release Notes for Version `1.0.0` (Copy & Paste)

```markdown
- Initial public release of `hitachi_vsp_rest` (Checkmk 2.3 / 2.4 / 2.5 native `cmk_addons_plugins` package).
- Unified REST-API special agent supporting Hitachi VSP G350 / G370 / G700 / G900 / E590 / E790 / E990, VSP One Block (B24 / B26 / B28 with automatic `/ConfigurationManager/simple/v1` fallback), and VSP G1000 / G1500 / F1500 / 5000 via Ops Center Configuration Manager.
- Includes automatic CTL1 to CTL2 controller failover, inter-process `flock` session limiting, Checkmk Password Store support, TLS 1.2+ CA-bundle verification, streaming decompression-bomb guards, and active secret/token redaction.
- Ships 13 check plugins (Storage System with power consumption graph, SIM Alerts with graceful HTTP 403 handling, Controllers with rolled-up CHB/CMG/CFM, PSUs, Fans, Backup Modules with battery life % graph & optional thresholds, Drive Boxes, SFP Transceivers Summary, Drives Summary, opt-in Individual Drives, opt-in FC/Host Ports, opt-in Storage Host Logins, opt-in Management TCP Reachability), graphing, HW/SW Inventory, 13 checkman manual pages, and 11 discovery/check parameter/special-agent rulesets.
```

---

## Pre-Upload Checklist

- [x] SemVer 3-digit version (`1.0.0`) in `plugin/manifest`
- [x] Only modern `cmk_addons_plugins` layout (no legacy `checkman.tar`, `checks.tar`, or `web.tar`)
- [x] All 13 checkman manual pages resolved cleanly via `cmk -M`
- [x] `libexec/agent_hitachi_vsp_rest` executable (`0755`) inside MKP archive
- [x] Zero `.pyc`, `__pycache__`, world-writable files, or test credentials inside MKP archive
- [x] Zero angle brackets in Exchange Description Markdown
- [x] `ruff check` and `pytest` (all unit, security, and simulator tests) passing
- [x] Built cleanly on Checkmk 2.3 container (`dist/hitachi_vsp_rest-1.0.0.mkp` + `.sha256`) and verified on Checkmk 2.5
- [x] Tested on real Hitachi VSP hardware (VSP G350) by the maintainer
- [ ] Create Git commit & tag `v1.0.0` and push to GitHub (triggers Release workflow)
- [ ] Upload `dist/hitachi_vsp_rest-1.0.0.mkp` on https://exchange.checkmk.com
