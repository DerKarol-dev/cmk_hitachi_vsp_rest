# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Security Best Practices for Deployment

When deploying `hitachi_vsp_rest` in production, follow these recommendations:

1. **Use a dedicated read-only storage account** — Never use an administrative write account for monitoring. Create a dedicated read-only Hitachi VSP REST API user with role **`Storage Administrator (View Only)`** assigned to **`All Resource Groups`** (required on VSP One Block and E-series so all GET endpoints succeed without write permissions).
2. **Keep TLS certificate verification enabled** — `verify_ssl=True` and minimum TLS 1.2 (`tls12`) are enabled by default and automatically trust internal CAs configured under *Setup → General → Global Settings → Trusted certificate authorities for SSL*. Only disable verification or select `legacy` TLS temporarily when testing self-signed/lab setups.
3. **Always use HTTPS in production** — HTTP transmits Basic Auth credentials in plaintext and is intended solely for isolated lab testing.
4. **Use the Checkmk Password Store** — Store REST API credentials in the Checkmk Password Store rather than plain text in rules so passwords never appear in `cmk -D` or process lists (`ps`).
5. **Restrict rule conditions** — Always bind the Special Agent rule to explicit hosts, a dedicated folder, or host tags/labels.
6. **Keep Hitachi VSP Microcode & Ops Center Configuration Manager patched** — Apply Hitachi Vantara security updates promptly:
   - **VSP One Block (B23/B24/B26/B28) & VSP G/F/E-series:** Keep DKC MAIN / GUM microcode patched against **`hitachi-sec-2026-309` (`CVE-2025-9661`)** (OS command injection in management/maintenance GUI `< A3-04-21-40/00`) and **`CVE-2026-41531`** (integrity check validation in DKC MAIN / GUM).
   - **External Ops Center API Configuration Manager / Configuration Manager:** Ensure version **`11.0.5-00` or later** to address **`hitachi-sec-2026-110` (`CVE-2025-0976`)** and **`hitachi-sec-2026-111` (`CVE-2025-5781`)**.
7. **TLS 1.2 / 1.3 & Forward Secrecy Compliance (SVOS / VSP One):** Modern Hitachi SVOS and VSP One Block firmware enforce **TLS 1.2+** (TLS 1.0/1.1 disabled; TLS 1.3 fully supported) with AEAD/GCM Forward-Secrecy cipher suites (`ECDHE`/`DHE` ≥ 2048-bit). This plugin enforces **TLS 1.2 minimum by default** (`tls12`) and offers strict **TLS 1.3-only** (`tls13`).

## Security Hardening Built Into the Plugin

- `trust_env=False` prevents proxy-hijacking (`HTTP_PROXY`/`HTTPS_PROXY`), proxy TLS mix-ups (`CVE-2026-97687`), and `.netrc` credential leakage (`CVE-2024-47081`).
- Strict input validation rejects URL authority/path injection in hostnames, invalid `storageDeviceId` values, invalid `--sections` / `--alert-types`, and path traversal or symlink escapes (`O_NOFOLLOW` + `fstat` owner check) in `--password-id`.
- `allow_redirects=False` plus explicit 3xx rejection, `Accept-Encoding: identity`, compressed/uncompressed response size caps (`16 MiB` data, `1 MiB` discovery, `64 KiB` auth), and streaming `zlib` decompression caps protect against memory exhaustion and decompression bombs (`CVE-2025-66418`, `CVE-2025-66471`, `CVE-2026-21441`, `CVE-2026-44432`).
- Active secret redaction masks passwords, Base64 Basic-Auth headers, and active `Session` tokens across `--debug`, error output, and failover error details (`primaryError`).
- Inter-process `flock` session limiting caps parallel REST sessions to at most 3 per storage system and guarantees `DELETE .../sessions/{sessionId}` on normal exit and `SIGTERM`/`SIGINT` (with a hard 5-second logout deadline).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, use GitHub's **Private Vulnerability Reporting** feature on this repository (`Security` → `Advisories` → `Report a vulnerability`) and include:

- Affected plugin version and Checkmk version
- Steps to reproduce or proof of concept
- Impact assessment and any suggested mitigation

You will receive an acknowledgment as soon as possible and updates throughout remediation.
