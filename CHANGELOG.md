# Changelog

All notable changes to `hitachi_vsp_rest` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-17

### Added
- **Special Agent (`agent_hitachi_vsp_rest`):**
  - Unified REST-API special agent supporting:
    - **Hitachi VSP G350 / G370 / G700 / G900 / E590 / E790 / E990** directly via the native embedded GUM Platform REST API (`/ConfigurationManager/v1`),
    - **Hitachi VSP One Block (B24 / B26 / B28)** via `/ConfigurationManager/v1` and automatic fallback (or explicit `api_mode=vsp_one_simple`) to the VSP One Block Administrator Simple REST API (`/ConfigurationManager/simple/v1`),
    - **Hitachi VSP G200 / G400 / G600 / G800 / G1000 / G1500 / F1500 / VSP 5000** via an external Hitachi Ops Center API Configuration Manager (port `23451` + optional explicit `--storage-device-id`).
  - Automatic **CTL1 → CTL2 controller failover** (either via an explicit secondary controller or optional **auto-learned peer cache** storing the API-reported `ctl2Ip` in Checkmk's owner-only site cache so a single WATO rule needs no static IPs) with configurable monitoring state on the `Storage System` service.
  - Clean session lifecycle (`POST .../sessions` → `Session <token>` → guaranteed `DELETE .../sessions/{sessionId}` on normal exit and `SIGTERM`/`SIGINT`, with re-entrancy protection and a 5-second logout deadline).
  - Inter-process `flock` concurrency cap (1..3 concurrent REST sessions per storage system) and global runtime budget (`--max-runtime`).
  - Checkmk Password Store integration (`--password-id` with path jail + `O_NOFOLLOW`/`fstat` hardening), TLS verification using Checkmk's site CA bundle with configurable minimum TLS version (`tls12` default, `tls13`, optional `legacy`), `trust_env=False`, strict payload/streaming decompression guards (`CVE-2025-66418/66471`, `CVE-2026-21441/44432`), and active secret/token redaction in logs and error output.
  - Pure-Python optional management TCP reachability probe (`socket.create_connection`, `CTL1`/`CTL2`/`SVP`, configurable TCP port and timeout, disabled by default).
- **Check Plugins (13 Plugins for Checkmk 2.3 / 2.4 / 2.5 `cmk.agent_based.v2`):**
  - `Storage System` (`hitachi_vsp_rest_system`): Storage model, serial number, Storage Device ID, DKC/SVOS microcode version, REST API mode, active controller (`ctlLocation`), system power consumption (W + graph), UPS mode, VSP One `health-status` evaluation, connected endpoint, and CTL1 → CTL2 failover alerting.
  - `SIM Alerts` (`hitachi_vsp_rest_alerts`): Active Service Information Messages across `CTL1`, `CTL2`, `DKC`, and `DKU` (or VSP One `simple/v1/objects/alerts`) with pagination, deduplication, configurable severity mapping (`Acute`, `Serious`, `Moderate`, `Service`), hex/decimal SIM reference code ignore list, graceful HTTP 403 (`KART40056-E`) handling, and possible failure parts.
  - `Controller %s` (`hitachi_vsp_rest_controllers`): Controller board health, temperature status, backup charge (%), and rolled-up Channel Boards (`CHB`), Cache Memories (`CMG`), and Cache Flash Memories (`CFM`) across both top-level (G350/E-series) and `dkcs[]`-nested (VSP One B24/B26/B28) payloads.
  - `PSU %s` (`hitachi_vsp_rest_psus`): Power supply operational state (`dkcpss`, `psus`, `dbps`, `chbbpss`) and input power status across DKC and drive boxes.
  - `Fan %s` (`hitachi_vsp_rest_fans`): Cooling fan module health (`fans`, `chbbfans`) across DKC and drive boxes.
  - `Backup Module %s` (`hitachi_vsp_rest_bkmfs`): Cache backup modules (`BKM-1`/`BKM-01`), cache flash (`ACLF`), and internal battery pack status and remaining life (%) with performance metric/graph and optional configurable lower thresholds (*Hitachi VSP REST Backup Modules / Batteries*).
  - `Drive Box %s` (`hitachi_vsp_rest_boxes`): Controller chassis and drive boxes (`driveBoxes` with `led` normalization, `CBX`/`DKU`/`ENC`).
  - `SFP Transceivers` (`hitachi_vsp_rest_sfps`): Compact summary across all SFP transceivers reported under `/components/instance` (`sfps`: status, type, 32/64 Gbps speed, `portCondition`).
  - `Drives` (`hitachi_vsp_rest_drives_summary`, default mode): Compact summary across all physical drives with severity-prioritized issues in natural slot order and configurable minimum healthy hot-spare thresholds.
  - `Drive %s` (`hitachi_vsp_rest_drives_individual`, opt-in mode): Individual per-drive hardware status, usage type, media type, parity group/pool, capacity, speed, serial number, and firmware.
  - `FC Port %s` (`hitachi_vsp_rest_ports`, opt-in section `ports`, disabled by default): FC/iSCSI/NVMe host port type, speed, WWN, attributes, and optional active host login tracking (`fetch_port_logins`, disabled by default) with automatic host group name & host mode resolution via `/host-groups`.
  - `Storage Host Login %s` (`hitachi_vsp_rest_host_logins`, opt-in discovery, disabled by default): Per-host initiator login monitoring (showing resolved host group name/ID and host mode) alerting when an online host WWN/initiator goes offline on a storage port.
  - `Management Reachability %s` (`hitachi_vsp_rest_mgmt_reachability`, opt-in TCP probe, disabled by default): Active TCP reachability and latency monitoring for `CTL1`, `CTL2`, and/or `SVP`.
- **Discovery, Check Parameters, Graphing & HW/SW Inventory:**
  - Modern `cmk.rulesets.v1` Special Agent, Check Parameter, and Discovery rulesets.
  - `cmk.graphing.v1` metrics and graphs for system power consumption (W), backup module battery life (%), management TCP reachability latency, and storage port active host logins.
  - HW/SW Inventory (`hitachi_vsp_rest`) populating `hardware.system`, `software.os`, `hardware.components.modules`, `hardware.components.chassis`, `hardware.storage.disks`, optional `hardware.storage.ports`, and optional `hardware.storage.host_logins` (logged-in WWNs, nicknames, resolved host groups, host modes, and online/offline state).
- **Documentation, Tests & Lab:**
  - Modern `cmk_addons_plugins` Checkman manual pages for all 13 check plugins.
  - Standalone `pytest` unit, security, and live HTTPS simulator tests (faithful real-hardware schemas for `VSP G350`, `VSP E590/E790`, and `VSP One B26/B28` plus `simple/v1` fallback) and GitHub Actions CI/Release workflows.
