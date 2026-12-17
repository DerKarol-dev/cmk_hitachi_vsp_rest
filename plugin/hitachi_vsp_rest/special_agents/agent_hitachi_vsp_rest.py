#!/usr/bin/env python3
# Copyright (C) 2026 DerKarol
# SPDX-License-Identifier: GPL-2.0-or-later
"""Special Agent for monitoring Hitachi VSP hardware health, SIM alerts, FC/Host ports & management reachability via REST API.

Targets:
- Native embedded GUM Platform REST API (/ConfigurationManager/v1) on Hitachi VSP
  G350 / G370 / G700 / G900 / E590 / E790 / E990 / VSP One Block B24 / B26 / B28
- VSP One Block Administrator Simple REST API (/ConfigurationManager/simple/v1)
  with automatic fallback (api_mode=auto) or explicit selection
- External Hitachi Ops Center API Configuration Manager (e.g. port 23451) for
  enterprise models such as VSP G1000 / G1500 / F1500 / VSP 5000 (SVP-backed)

Features:
- Automatic CTL1 -> CTL2 controller failover
- Clean session lifecycle (POST .../sessions -> DELETE .../sessions/{sessionId})
- SIGTERM/SIGINT-safe session logout and global runtime budget
- Inter-process flock concurrency cap per storage system
- Checkmk Password Store support, CA bundle integration, and CVE-2025/2026 hardening
- Optional FC/Host port & host-login monitoring (opt-in) and optional management
  controller TCP reachability probing (CTL1 / CTL2 / SVP, opt-in)
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import fcntl
import hashlib
import ipaddress
import json
import math
import os
import re
import signal
import socket
import ssl
import stat
import sys
import tempfile
import time
import zlib
from collections.abc import Iterable, Sequence
from typing import Any

import requests
from requests.adapters import HTTPAdapter
import urllib3


MAX_RESPONSE_BYTES = 16 * 1024 * 1024  # 16 MiB memory-DoS guard
MAX_DISCOVERY_BYTES = 1 * 1024 * 1024  # 1 MiB cap for /objects/storages discovery
MAX_AUTH_RESPONSE_BYTES = 64 * 1024    # 64 KiB cap for login/logout responses
MAX_CONCURRENT_SESSIONS_HARD_CAP = 3
MAX_ALERTS_PER_TYPE = 500
MAX_ACTION_CODES_PER_ALERT = 16
MAX_COMPONENTS_PER_CATEGORY = 512
MAX_DRIVES = 2048
MAX_PORTS = 512
MAX_LOGINS_PER_PORT = 256
MAX_HOST_GROUPS = 4096
PEER_CACHE_MAX_AGE_SEC = 30 * 86400  # 30 days max age for learned CTL2 peer IP
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]+")
_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$"
)
_STORAGE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SESSION_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{8,512}$")
_SUBBOARD_CTL_NUM_RE = re.compile(r"(?:CTL|CHB|DKB|LANB|CFM)[-\s]?0?([12])")
_CTL_TRAILING_NUM_RE = re.compile(r"0?([12])$")
_VALID_ALERT_TYPES = frozenset({"CTL1", "CTL2", "DKC", "DKU"})
_VALID_TLS_VERSIONS = frozenset({"tls12", "tls13", "legacy"})
_VALID_API_MODES = frozenset({"auto", "classic", "vsp_one_simple"})
_VALID_MGMT_TARGETS = frozenset({"CTL1", "CTL2", "SVP"})

DEFAULT_SECTIONS = (
    "system",
    "components",
    "drives",
    "alerts",
)
ALL_SECTIONS = (
    "system",
    "components",
    "drives",
    "alerts",
    "ports",
)
_VALID_SECTIONS = frozenset(ALL_SECTIONS)
DEFAULT_ALERT_TYPES = ("CTL1", "CTL2", "DKC", "DKU")
DEFAULT_MGMT_TARGETS = ("CTL1", "CTL2")

_STORAGE_KEYS = frozenset(
    {
        "storageDeviceId",
        "model",
        "serialNumber",
        "dkcMicroVersion",
        "ip",
        "ctlLocation",
        "svpIp",
        "ctl1Ip",
        "ctl2Ip",
        "isSecure",
        "communicationModes",
    }
)
_DRIVE_KEYS = frozenset(
    {
        "driveLocationId",
        "driveTypeName",
        "driveType",
        "driveMediaType",
        "driveSpeed",
        "totalCapacity",
        "usageType",
        "status",
        "parityGroupId",
        "serialNumber",
        "firmwareRevision",
    }
)
_ALERT_KEYS = frozenset(
    {
        "alertIndex",
        "alertId",
        "alertID",
        "occurenceTime",
        "occurrenceTime",
        "referenceCode",
        "errorLevel",
        "errorSection",
        "errorDetail",
        "location",
        "actionCodes",
    }
)
_ACTION_CODE_KEYS = frozenset({"possibleFailureParts", "accLocation", "actionCode"})
_CTL_KEYS = frozenset(
    {
        "ctlId",
        "id",
        "location",
        "type",
        "status",
        "temperature",
        "temperatureStatus",
        "charge",
        "partNumber",
        "serialNumber",
        "chbs",
        "dkbs",
        "lanbs",
        "cacheMemories",
        "cacheFlashMemories",
    }
)
_SUBBOARD_KEYS = frozenset({"chbId", "dkbId", "lanbId", "id", "location", "type", "status", "cacheSize"})
_SFP_KEYS = frozenset({"portId", "location", "status", "type", "speed", "portCondition"})
_PSU_KEYS = frozenset(
    {"psuId", "id", "location", "parentLocation", "type", "status", "inputPowerStatus", "partNumber", "serialNumber"}
)
_FAN_KEYS = frozenset({"fanId", "id", "location", "parentLocation", "type", "status", "partNumber"})
_BKMF_KEYS = frozenset(
    {"bkmfId", "id", "location", "parentLocation", "type", "status", "batteryStatus", "aclfInstalled", "batteries"}
)
_BATTERY_KEYS = frozenset({"location", "life", "status"})
_BOX_KEYS = frozenset(
    {"cbxId", "dkuId", "encId", "id", "location", "boxType", "type", "status", "led", "drivesCount", "partNumber", "serialNumber"}
)
_PORT_KEYS = frozenset(
    {
        "portId",
        "portType",
        "portSpeed",
        "portAttributes",
        "wwn",
        "fabricMode",
        "portConnection",
        "lunSecuritySetting",
        "loopId",
        "portMode",
        "status",
    }
)
_LOGIN_KEYS = frozenset(
    {
        "loginWwn",
        "wwnNickName",
        "hostGroupId",
        "hostGroupName",
        "hostMode",
        "isLoggedIn",
        "loginIscsiName",
    }
)


def _redact_secrets(text: str, secrets: Iterable[str | None]) -> str:
    """Mask known credentials, Basic-Auth strings, or session tokens before logging/output."""
    redacted = text
    for secret in secrets:
        if secret and len(secret) >= 3 and secret in redacted:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def _sanitize_log_text(text: str, max_len: int = 200) -> str:
    """Remove control characters/newlines and cap length to prevent log injection."""
    return _CONTROL_CHARS_RE.sub(" ", text).strip()[:max_len]


def _pick_keys(obj: dict[str, Any], allowed_keys: Iterable[str]) -> dict[str, Any]:
    return {k: obj[k] for k in allowed_keys if k in obj}


def _ensure_list(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    if isinstance(raw, dict):
        return [raw]
    return []


def _resolve_ssl_verify(verify_ssl: bool) -> bool | str:
    """Use Checkmk's site CA bundle when verify_ssl=True even with trust_env=False."""
    if not verify_ssl:
        return False
    omd_root = os.environ.get("OMD_ROOT")
    if omd_root:
        ca_bundle = os.path.join(omd_root, "var", "ssl", "ca-certificates.crt")
        if os.path.isfile(ca_bundle):
            return ca_bundle
    return True


def _format_and_validate_host(host: str) -> str:
    """Validate hostname or IPv4/IPv6 address to prevent URL/authority injection."""
    clean = host.strip()
    if not clean or len(clean) > 253:
        raise ValueError("Invalid target host.")
    candidate = clean[1:-1] if clean.startswith("[") and clean.endswith("]") else clean
    try:
        ip = ipaddress.ip_address(candidate)
        return f"[{ip}]" if ip.version == 6 else str(ip)
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(clean):
        raise ValueError(f"Invalid hostname syntax: {clean!r}")
    return clean


def _validate_storage_device_id(storage_id: str) -> str:
    clean = storage_id.strip()
    if not _STORAGE_ID_RE.match(clean):
        raise ValueError(f"Invalid storageDeviceId syntax: {clean!r}")
    return clean


def _get_lock_dir(host_key: str) -> str | None:
    """Return an owner-only site-local lock directory under $OMD_ROOT/tmp/check_mk/cache/hitachi_vsp_rest/."""
    omd_root = os.environ.get("OMD_ROOT")
    if not omd_root:
        return None
    parent_dir = os.path.join(omd_root, "tmp", "check_mk", "cache", "hitachi_vsp_rest")
    lock_dir = os.path.join(parent_dir, host_key)
    uid = os.getuid()
    try:
        for target_dir in (parent_dir, lock_dir):
            if os.path.lexists(target_dir):
                st = os.lstat(target_dir)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
                    return None
            else:
                os.makedirs(target_dir, mode=0o700, exist_ok=True)
                st = os.lstat(target_dir)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
                    return None
            os.chmod(target_dir, 0o700)
    except OSError:
        return None
    return lock_dir


class _StorageSessionSlot:
    """Limits concurrent REST sessions per storage array across parallel Checkmk workers."""

    def __init__(
        self,
        lock_dir: str | None,
        max_sessions: int,
        deadline: float,
        log_fn: Any,
    ) -> None:
        self.lock_dir = lock_dir
        self.max_sessions = max(1, min(max_sessions, MAX_CONCURRENT_SESSIONS_HARD_CAP))
        self.deadline = deadline
        self.log = log_fn
        self._fd: int | None = None

    def acquire(self) -> None:
        if not self.lock_dir:
            return
        open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        waited = False
        while True:
            for idx in range(self.max_sessions):
                lock_path = os.path.join(self.lock_dir, f"session_slot_{idx}.lock")
                fd: int | None = None
                try:
                    fd = os.open(lock_path, open_flags, 0o600)
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                        os.close(fd)
                        fd = None
                        return
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self._fd = fd
                    if waited:
                        self.log(f"Acquired REST session slot {idx + 1}/{self.max_sessions}.")
                    return
                except BlockingIOError:
                    if fd is not None:
                        os.close(fd)
                except OSError:
                    if fd is not None:
                        os.close(fd)
                    return

            if time.monotonic() >= self.deadline - 5.0:
                raise RuntimeError(
                    f"Timed out waiting for a free Hitachi REST session slot "
                    f"(max {self.max_sessions} concurrent sessions)."
                )
            if not waited:
                self.log(
                    f"All {self.max_sessions} REST session slots busy for this storage; waiting..."
                )
                waited = True
            time.sleep(0.25)

    def release(self) -> None:
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None


class _ReusableTLSAdapter(HTTPAdapter):
    """HTTPAdapter reusing a single pre-loaded SSLContext to avoid repeated CA bundle parsing."""

    def __init__(self, ssl_context: ssl.SSLContext | None = None, **kwargs: Any) -> None:
        self._ssl_context = ssl_context
        super().__init__(**kwargs)

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> Any:
        if self._ssl_context is not None:
            kwargs["ssl_context"] = self._ssl_context
        return super().init_poolmanager(*args, **kwargs)

    def cert_verify(self, conn: Any, url: str, verify: Any, cert: Any) -> None:
        if self._ssl_context is not None:
            conn.cert_reqs = "CERT_REQUIRED" if verify else "CERT_NONE"
            conn.ca_certs = None
            conn.ca_cert_dir = None
            return
        super().cert_verify(conn, url, verify, cert)


def _build_ssl_context(verify_ssl: bool | str, tls_min_version: str) -> ssl.SSLContext:
    """Create a hardened SSLContext with configurable minimum TLS version (default: TLS 1.2)."""
    if tls_min_version not in _VALID_TLS_VERSIONS:
        raise ValueError(f"Invalid tls_min_version: {tls_min_version!r}")

    if verify_ssl:
        ca_file = verify_ssl if isinstance(verify_ssl, str) else None
        ssl_ctx = ssl.create_default_context(cafile=ca_file)
        ssl_ctx.check_hostname = True
        ssl_ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

    if tls_min_version == "tls13":
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    elif tls_min_version == "tls12":
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    else:
        # Optional legacy mode for testing older firmware / legacy certificates
        ssl_ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    return ssl_ctx


class _AuthError(RuntimeError):
    """Authentication or authorization error (should not trigger controller failover)."""


class _BudgetExceededError(RuntimeError):
    """Global runtime budget exceeded while reading an HTTP response."""


class HitachiVSPRESTClient:
    """HTTP/HTTPS REST client for Hitachi VSP (/ConfigurationManager/v1 and VSP One /simple/v1)."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        *,
        protocol: str = "https",
        port: int = 443,
        verify_ssl: bool = True,
        tls_min_version: str = "tls12",
        api_mode: str = "auto",
        timeout: int = 15,
        max_runtime: int = 50,
        deadline: float | None = None,
        debug: bool = False,
    ) -> None:
        validated_host = _format_and_validate_host(host)
        if not (1 <= port <= 65535):
            raise ValueError(f"Invalid TCP port: {port}")
        if not (1 <= timeout <= 120):
            raise ValueError(f"Invalid timeout (must be 1..120s): {timeout}")
        if not (10 <= max_runtime <= 300):
            raise ValueError(f"Invalid max-runtime (must be 10..300s): {max_runtime}")
        if tls_min_version not in _VALID_TLS_VERSIONS:
            raise ValueError(f"Invalid tls-min-version: {tls_min_version!r}")
        if api_mode not in _VALID_API_MODES:
            raise ValueError(f"Invalid api-mode: {api_mode!r}")
        if not username or any(ch in username for ch in ("\r", "\n", "\x00")):
            raise ValueError("Invalid username: must be non-empty and contain no control characters.")

        self.host = validated_host
        self.base_url = f"{protocol}://{validated_host}:{port}"
        self.api_root = f"{self.base_url}/ConfigurationManager/v1"
        self.simple_api_root = f"{self.base_url}/ConfigurationManager/simple/v1"
        self.api_mode = api_mode
        self.active_api_mode = "vsp_one_simple" if api_mode == "vsp_one_simple" else "classic"
        self.username = username
        self.password = password
        self.verify_ssl = _resolve_ssl_verify(verify_ssl)
        self.tls_min_version = tls_min_version
        self.timeout = timeout
        self.max_runtime = max_runtime
        self.start_mono = time.monotonic()
        self.deadline = deadline if deadline is not None else (self.start_mono + max_runtime)
        self.budget_exhausted = False
        self.debug = debug

        self.session = requests.Session()
        # Prevent credential/token leakage via HTTP(S)_PROXY or ~/.netrc (CVE-2024-47081)
        self.session.trust_env = False
        self.storage_device_id: str | None = None
        self.session_id: str | None = None
        self.session_token: str | None = None
        self.last_status_code: int = 0
        self._redaction_tokens: list[str] = []
        if password:
            self._redaction_tokens.append(password)
            b64_basic = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
            self._redaction_tokens.append(b64_basic)

        if protocol == "https":
            if not verify_ssl:
                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            ssl_ctx = _build_ssl_context(self.verify_ssl, self.tls_min_version)
            self.session.mount("https://", _ReusableTLSAdapter(ssl_context=ssl_ctx))

        self.session.headers.update(
            {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Accept-Encoding": "identity",
            }
        )

    def _safe_text(self, text: str, max_len: int = 200) -> str:
        return _sanitize_log_text(_redact_secrets(text, self._redaction_tokens), max_len)

    def _log(self, msg: str) -> None:
        if self.debug:
            elapsed = time.monotonic() - self.start_mono
            sys.stderr.write(f"[hitachi_vsp_rest +{elapsed:5.2f}s] {self._safe_text(msg, 300)}\n")

    def remaining_budget(self, reserve: float = 3.0) -> float:
        return self.deadline - reserve - time.monotonic()

    def _read_limited(
        self,
        resp: requests.Response,
        max_bytes: int,
        context: str,
        *,
        enforce_deadline: bool = True,
        deadline_override: float | None = None,
    ) -> bytes:
        """Read response with strict size/time/redirect caps (CVE-2025-66418/66471, CVE-2026-21441/44432)."""
        # Never drain or decompress redirect bodies (mitigates CVE-2026-21441 & CVE-2026-44432)
        if 300 <= resp.status_code < 400:
            raise RuntimeError(f"{context} rejected unexpected HTTP redirect ({resp.status_code})")

        raw_cl = resp.headers.get("Content-Length", "").strip()
        if raw_cl:
            try:
                content_length = int(raw_cl)
            except ValueError as exc:
                raise RuntimeError(
                    f"{context} rejected malformed Content-Length header: {_sanitize_log_text(raw_cl, 40)}"
                ) from exc
            if content_length < 0 or content_length > max_bytes:
                raise RuntimeError(
                    f"{context} Content-Length ({content_length}) exceeds maximum allowed size ({max_bytes} bytes)"
                )

        raw_ce = resp.headers.get("Content-Encoding", "").strip()
        encodings = [e.strip().lower() for e in raw_ce.split(",") if e.strip()] if raw_ce else []
        if len(encodings) > 1:
            raise RuntimeError(
                f"{context} rejected stacked Content-Encoding header: {_sanitize_log_text(raw_ce, 80)}"
            )
        encoding = encodings[0] if encodings else "identity"
        if encoding not in ("identity", "gzip", "x-gzip", "deflate"):
            raise RuntimeError(
                f"{context} rejected unsupported Content-Encoding: {_sanitize_log_text(encoding, 40)}"
            )

        decompressor = None
        if encoding in ("gzip", "x-gzip"):
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif encoding == "deflate":
            decompressor = zlib.decompressobj(zlib.MAX_WBITS)

        eff_deadline = deadline_override if deadline_override is not None else self.deadline
        max_compressed_bytes = max_bytes + 65536
        compressed_read = 0
        raw_chunks = bytearray()
        for chunk in resp.raw.stream(65536, decode_content=False):
            if enforce_deadline and time.monotonic() > eff_deadline:
                raise _BudgetExceededError(f"{context} exceeded runtime deadline while reading response")
            if not chunk:
                continue
            compressed_read += len(chunk)
            if compressed_read > max_compressed_bytes:
                raise RuntimeError(
                    f"{context} exceeded maximum allowed compressed response size ({max_compressed_bytes} bytes)"
                )
            if decompressor is not None:
                remaining = (max_bytes - len(raw_chunks)) + 1
                try:
                    decoded = decompressor.decompress(chunk, remaining)
                except zlib.error as exc:
                    raise RuntimeError(
                        f"{context} failed to decompress response ({encoding}): {_sanitize_log_text(str(exc), 120)}"
                    ) from exc
                raw_chunks.extend(decoded)
                if len(raw_chunks) > max_bytes or decompressor.unconsumed_tail:
                    raise RuntimeError(
                        f"{context} exceeded maximum allowed response size ({max_bytes} bytes)"
                    )
            else:
                raw_chunks.extend(chunk)
                if len(raw_chunks) > max_bytes:
                    raise RuntimeError(
                        f"{context} exceeded maximum allowed response size ({max_bytes} bytes)"
                    )

        if decompressor is not None:
            remaining = (max_bytes - len(raw_chunks)) + 1
            try:
                tail = decompressor.flush(remaining)
            except zlib.error as exc:
                raise RuntimeError(
                    f"{context} failed to finalize decompression ({encoding}): {_sanitize_log_text(str(exc), 120)}"
                ) from exc
            raw_chunks.extend(tail)
            if len(raw_chunks) > max_bytes:
                raise RuntimeError(
                    f"{context} exceeded maximum allowed response size ({max_bytes} bytes)"
                )

        resp._content_consumed = True  # noqa: SLF001
        return bytes(raw_chunks)

    def discover_storage(self, explicit_storage_id: str | None = None) -> dict[str, Any]:
        """Discover the storageDeviceId via /ConfigurationManager/v1/objects/storages or select VSP One simple/v1."""
        if self.api_mode == "vsp_one_simple":
            self.active_api_mode = "vsp_one_simple"
            if explicit_storage_id:
                self.storage_device_id = _validate_storage_device_id(explicit_storage_id)
                return {"storageDeviceId": self.storage_device_id}
            return {}

        if explicit_storage_id:
            self.active_api_mode = "classic"
            self.storage_device_id = _validate_storage_device_id(explicit_storage_id)
            return {"storageDeviceId": self.storage_device_id}

        url = f"{self.api_root}/objects/storages"
        rem = self.remaining_budget()
        if rem < 2.0:
            raise RuntimeError("Global runtime budget exhausted before storage discovery.")
        req_timeout = (min(float(self.timeout), 10.0, rem), min(float(self.timeout), rem))
        t0 = time.monotonic()
        self._log(f"GET {url}")
        with self.session.get(
            url,
            verify=self.verify_ssl,
            timeout=req_timeout,
            allow_redirects=False,
            stream=True,
        ) as resp:
            status_code = resp.status_code
            raw_body = self._read_limited(resp, MAX_DISCOVERY_BYTES, "GET /objects/storages")

        # Some reverse proxies or hardened endpoints require Basic Auth on /objects/storages
        if status_code == 401:
            rem_retry = self.remaining_budget()
            if rem_retry < 1.5:
                raise _BudgetExceededError("Global runtime budget exhausted before Basic Auth storage discovery.")
            req_timeout_retry = (min(float(self.timeout), 10.0, rem_retry), min(float(self.timeout), rem_retry))
            self._log("GET /objects/storages returned 401; retrying with Basic Auth.")
            with self.session.get(
                url,
                auth=(self.username, self.password),
                verify=self.verify_ssl,
                timeout=req_timeout_retry,
                allow_redirects=False,
                stream=True,
            ) as resp:
                status_code = resp.status_code
                raw_body = self._read_limited(resp, MAX_DISCOVERY_BYTES, "GET /objects/storages")

        dur = time.monotonic() - t0
        if status_code in (401, 403):
            raise _AuthError(
                f"Authentication failed on {self.base_url} during storage discovery (HTTP {status_code})."
            )
        if status_code in (404, 405, 501) and self.api_mode == "auto":
            self.active_api_mode = "vsp_one_simple"
            self._log(
                f"Classic /ConfigurationManager/v1/objects/storages returned HTTP {status_code}; "
                "falling back to VSP One Block simple API (/ConfigurationManager/simple/v1)."
            )
            return {}
        if status_code != 200:
            err_msg = self._safe_text(raw_body.decode("utf-8", errors="replace"))
            raise RuntimeError(
                f"Storage discovery failed on {self.base_url} (HTTP {status_code} in {dur:.2f}s): {err_msg}"
            )

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except ValueError as exc:
            raise RuntimeError("Storage discovery returned invalid JSON.") from exc

        entries = _ensure_list(payload.get("data") if isinstance(payload, dict) else payload)
        if not entries:
            raise RuntimeError(f"No storage system returned by {url}.")
        if len(entries) > 1:
            self._log(
                f"Discovery returned {len(entries)} storage systems; selecting first entry "
                f"(use --storage-device-id to target a specific array)."
            )

        entry = entries[0]
        raw_id = str(entry.get("storageDeviceId") or "").strip()
        if not raw_id:
            raise RuntimeError("Storage discovery response did not contain storageDeviceId.")
        self.active_api_mode = "classic"
        self.storage_device_id = _validate_storage_device_id(raw_id)
        self._log(
            f"Discovered storage {self.storage_device_id} "
            f"(model={entry.get('model', 'unknown')}, {dur:.2f}s)."
        )
        return _normalize_storage_info(entry)

    def login(self) -> None:
        """Create a Hitachi REST session (classic /v1 or VSP One /simple/v1) and store its Session token."""
        if self.active_api_mode == "vsp_one_simple":
            url = f"{self.simple_api_root}/objects/sessions"
        else:
            if not self.storage_device_id:
                raise RuntimeError("storageDeviceId must be discovered before login.")
            url = f"{self.api_root}/objects/storages/{self.storage_device_id}/sessions"
        t0 = time.monotonic()
        status_code = 0
        raw_body = b""
        for attempt in range(2):
            rem = self.remaining_budget()
            if rem < 2.0:
                raise _BudgetExceededError("Global runtime budget exhausted before login.")
            req_timeout = (min(float(self.timeout), 10.0, rem), min(float(self.timeout), rem))
            self._log(f"POST {url}" + (" (retry after HTTP 503)" if attempt else ""))
            with self.session.post(
                url,
                auth=(self.username, self.password),
                json={"aliveTime": 60},
                verify=self.verify_ssl,
                timeout=req_timeout,
                allow_redirects=False,
                stream=True,
            ) as resp:
                status_code = resp.status_code
                raw_body = self._read_limited(resp, MAX_AUTH_RESPONSE_BYTES, "POST /sessions")
            # Per Hitachi REST API guidance, HTTP 503 may occur briefly when the 64-session ceiling is hit
            if status_code == 503 and attempt == 0 and self.remaining_budget() > 4.0:
                time.sleep(1.5)
                continue
            break

        dur = time.monotonic() - t0
        if status_code in (401, 403):
            self.password = ""
            raise _AuthError(
                f"Login rejected by {self.base_url} (HTTP {status_code} in {dur:.2f}s)."
            )
        if status_code not in (200, 201):
            err_msg = self._safe_text(raw_body.decode("utf-8", errors="replace"))
            raise RuntimeError(
                f"Login failed on {self.base_url} (HTTP {status_code} in {dur:.2f}s): {err_msg}"
            )

        try:
            data = json.loads(raw_body.decode("utf-8"))
        except ValueError as exc:
            raise RuntimeError("Login succeeded but returned invalid JSON.") from exc

        token = str(data.get("token") or "").strip() if isinstance(data, dict) else ""
        raw_sess_id = None
        if isinstance(data, dict):
            raw_sess_id = data.get("sessionId") if data.get("sessionId") is not None else data.get("id")
        if not token or raw_sess_id is None or isinstance(raw_sess_id, bool):
            raise RuntimeError("Login response did not contain valid token and sessionId.")

        sess_id_str = str(raw_sess_id).strip()
        if not _SESSION_ID_RE.match(sess_id_str):
            raise RuntimeError("Login response contained an invalid sessionId format.")
        if not _SESSION_TOKEN_RE.match(token):
            raise RuntimeError("Login response contained an invalid session token format.")

        self.session_token = token
        self.session_id = sess_id_str
        self._redaction_tokens.append(token)
        self.password = ""
        self.session.headers["Authorization"] = f"Session {token}"
        self._log(f"Session created (mode={self.active_api_mode}, sessionId={sess_id_str}, {dur:.2f}s).")

    def logout(self) -> None:
        """Delete the active Hitachi REST session cleanly."""
        try:
            if not self.session_token or self.session_id is None:
                return
            if self.active_api_mode == "vsp_one_simple":
                url = f"{self.simple_api_root}/objects/sessions/{self.session_id}"
            else:
                if not self.storage_device_id:
                    return
                url = (
                    f"{self.api_root}/objects/storages/{self.storage_device_id}"
                    f"/sessions/{self.session_id}"
                )
            t0 = time.monotonic()
            self._log(f"DELETE {url}")
            with self.session.delete(
                url,
                verify=self.verify_ssl,
                timeout=(3.0, min(float(self.timeout), 5.0)),
                allow_redirects=False,
                stream=True,
            ) as resp:
                self._read_limited(
                    resp,
                    MAX_AUTH_RESPONSE_BYTES,
                    "DELETE /sessions",
                    enforce_deadline=True,
                    deadline_override=time.monotonic() + 5.0,
                )
            self._log(f"Session closed ({time.monotonic() - t0:.2f}s).")
        except Exception as exc:  # noqa: BLE001
            self._log(f"Logout warning: {self._safe_text(str(exc))}")
        finally:
            self.password = ""
            self.session_token = None
            self.session_id = None
            self.session.headers.pop("Authorization", None)
            self._redaction_tokens.clear()
            self.session.close()

    def get(
        self,
        rel_path: str,
        *,
        params: dict[str, Any] | None = None,
        optional: bool = False,
    ) -> dict[str, Any] | None:
        """Perform an authenticated GET against the active Hitachi REST API root."""
        rem = self.remaining_budget()
        if rem < 1.5:
            self.budget_exhausted = True
            self._log(f"Runtime budget reached; skipping GET {rel_path}")
            return None

        clean_rel = rel_path.lstrip("/")
        if self.active_api_mode == "vsp_one_simple":
            url = f"{self.simple_api_root}/objects/{clean_rel}" if clean_rel else f"{self.simple_api_root}/objects/storage"
        else:
            if not self.storage_device_id:
                raise RuntimeError("storageDeviceId not initialized.")
            if clean_rel:
                url = f"{self.api_root}/objects/storages/{self.storage_device_id}/{clean_rel}"
            else:
                url = f"{self.api_root}/objects/storages/{self.storage_device_id}"

        req_timeout = (min(float(self.timeout), 10.0, rem), min(float(self.timeout), rem))
        t0 = time.monotonic()
        self.last_status_code = 0
        self._log(f"GET {url}" + (f" params={params}" if params else ""))
        try:
            with self.session.get(
                url,
                params=params,
                verify=self.verify_ssl,
                timeout=req_timeout,
                allow_redirects=False,
                stream=True,
            ) as resp:
                status_code = resp.status_code
                self.last_status_code = status_code
                raw_body = self._read_limited(resp, MAX_RESPONSE_BYTES, f"GET {clean_rel or 'storage'}")
        except _BudgetExceededError:
            self.budget_exhausted = True
            self._log(f"Runtime budget reached while reading GET {clean_rel or 'storage'}")
            if optional:
                return None
            raise
        except (requests.Timeout, urllib3.exceptions.TimeoutError, TimeoutError):
            self._log(f"Timeout on GET {clean_rel or 'storage'} after {time.monotonic() - t0:.2f}s")
            if optional:
                return None
            raise
        except (requests.RequestException, urllib3.exceptions.HTTPError, OSError) as exc:
            self._log(f"Request error on GET {clean_rel or 'storage'}: {self._safe_text(str(exc))}")
            if optional:
                return None
            raise

        dur = time.monotonic() - t0
        if status_code == 204 or not raw_body.strip():
            self._log(f"GET {clean_rel or 'storage'} -> HTTP {status_code} empty ({dur:.2f}s)")
            return {}
        if status_code in (400, 404, 412, 501) and optional:
            self._log(
                f"Optional endpoint {clean_rel or 'storage'} returned HTTP {status_code} ({dur:.2f}s): "
                f"{self._safe_text(raw_body.decode('utf-8', errors='replace'), 120)}"
            )
            return None
        if status_code != 200:
            err_msg = self._safe_text(raw_body.decode("utf-8", errors="replace"))
            if optional:
                self._log(f"Optional GET {clean_rel or 'storage'} HTTP {status_code}: {err_msg}")
                return None
            raise RuntimeError(
                f"GET {clean_rel or 'storage'} failed (HTTP {status_code} in {dur:.2f}s): {err_msg}"
            )

        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except ValueError as exc:
            if optional:
                self._log(f"Invalid JSON from optional endpoint {clean_rel}: {exc}")
                return None
            raise RuntimeError(f"Invalid JSON from GET {clean_rel}.") from exc

        self._log(f"GET {clean_rel or 'storage'} -> HTTP 200 ({len(raw_body)} B in {dur:.2f}s)")
        return parsed if isinstance(parsed, dict) else {"data": parsed}


def _project_component(category: str, item: dict[str, Any]) -> dict[str, Any]:
    """Project hardware component entries onto whitelisted fields to prevent payload bloat."""
    if category == "ctls":
        out = _pick_keys(item, _CTL_KEYS)
        for sub_key in ("chbs", "dkbs", "lanbs", "cacheMemories", "cacheFlashMemories"):
            if sub_key in out:
                out[sub_key] = [
                    _pick_keys(b, _SUBBOARD_KEYS)
                    for b in _ensure_list(out[sub_key])[:MAX_COMPONENTS_PER_CATEGORY]
                ]
        return out
    if category == "psus":
        return _pick_keys(item, _PSU_KEYS)
    if category == "fans":
        return _pick_keys(item, _FAN_KEYS)
    if category == "bkmfs":
        out = _pick_keys(item, _BKMF_KEYS)
        if "batteries" in out:
            out["batteries"] = [
                _pick_keys(b, _BATTERY_KEYS)
                for b in _ensure_list(out["batteries"])[:MAX_COMPONENTS_PER_CATEGORY]
            ]
        return out
    if category == "sfps":
        return _pick_keys(item, _SFP_KEYS)
    return _pick_keys(item, _BOX_KEYS)


def _match_ctl_index(loc: str, ctl_locs: list[str]) -> int | None:
    """Match a board/cache location (e.g. 'CHB-1A', 'CHB-01A', 'CTL01 CMG0', 'CFM-02') to its CTL index."""
    up = loc.upper()
    for idx, ctl_loc in enumerate(ctl_locs):
        if ctl_loc and ctl_loc.upper() in up:
            return idx
    m = _SUBBOARD_CTL_NUM_RE.search(up)
    if m:
        num = int(m.group(1))
        for idx, ctl_loc in enumerate(ctl_locs):
            c_m = _CTL_TRAILING_NUM_RE.search(ctl_loc.strip())
            if c_m and int(c_m.group(1)) == num:
                return idx
        if 0 <= num - 1 < len(ctl_locs):
            return num - 1
    return None


def _normalize_drive_box(box: dict[str, Any]) -> dict[str, Any]:
    """Normalize G350/E-series driveBoxes entries (which report 'led' instead of 'status')."""
    out = dict(box)
    if not out.get("status"):
        led = str(out.get("led") or "").strip().upper()
        if led in ("OFF", "NORMAL", "GOOD", ""):
            out["status"] = "Normal"
        else:
            out["status"] = f"Warning (LED: {led})"
    if out.get("drivesCount") is None and isinstance(out.get("drives"), list):
        out["drivesCount"] = len(out["drives"])
    return out


def _normalize_components(raw_payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize and project Hitachi /components/instance payloads across G350, E-series, VSP One (dkcs[]), and CM."""
    root: dict[str, Any] = raw_payload
    if isinstance(raw_payload.get("data"), dict):
        root = raw_payload["data"]

    # VSP One Block (B24/B26/B28) nests DKC components inside root["dkcs"][],
    # while VSP G350 / E-series place them at top-level. Collect from root AND every DKC container.
    dkc_containers = _ensure_list(root.get("dkcs"))[:MAX_COMPONENTS_PER_CATEGORY]
    scopes: list[dict[str, Any]] = [root, *dkc_containers]

    raw_lists: dict[str, list[dict[str, Any]]] = {
        "ctls": [],
        "psus": [],
        "fans": [],
        "bkmfs": [],
        "dkus": [],
        "cbxs": [],
        "encs": [],
        "sfps": [],
    }

    seen_locs: dict[str, set[str]] = {cat: set() for cat in raw_lists}

    def _append_unique(target_cat: str, items: list[dict[str, Any]], parent_loc: str = "") -> None:
        for item in items:
            if len(raw_lists[target_cat]) >= MAX_COMPONENTS_PER_CATEGORY:
                break
            loc = str(item.get("location") or item.get("portId") or item.get("id") or "").strip()
            enriched = dict(item)
            if loc and loc in seen_locs[target_cat]:
                if parent_loc and parent_loc not in loc:
                    qualified_loc = f"{parent_loc} {loc}"
                    if qualified_loc in seen_locs[target_cat]:
                        continue
                    enriched["location"] = qualified_loc
                    loc = qualified_loc
                else:
                    continue
            if parent_loc and "parentLocation" not in enriched:
                enriched["parentLocation"] = parent_loc
            raw_lists[target_cat].append(enriched)
            if loc:
                seen_locs[target_cat].add(loc)

    for scope in scopes:
        scope_loc = str(scope.get("location") or "") if scope is not root else ""
        _append_unique("ctls", _ensure_list(scope.get("ctls")), parent_loc=scope_loc)
        _append_unique("bkmfs", _ensure_list(scope.get("bkmfs")), parent_loc=scope_loc)
        _append_unique("dkus", _ensure_list(scope.get("dkus")), parent_loc=scope_loc)
        _append_unique("cbxs", _ensure_list(scope.get("cbxs")), parent_loc=scope_loc)
        _append_unique("encs", _ensure_list(scope.get("encs")), parent_loc=scope_loc)
        _append_unique("sfps", _ensure_list(scope.get("sfps")), parent_loc=scope_loc)

        # PSU aliases: psus (CM/E), dkcpss (G350 & VSP One DKC PSUs), chbbpss (CHB box PSUs)
        for psu_key in ("psus", "dkcpss", "chbbpss"):
            _append_unique("psus", _ensure_list(scope.get(psu_key)), parent_loc=scope_loc)

        # Fan aliases: fans, chbbfans
        for fan_key in ("fans", "chbbfans"):
            _append_unique("fans", _ensure_list(scope.get(fan_key)), parent_loc=scope_loc)

        # G350 / VSP One driveBoxes (each may contain nested dbps PSUs and encs)
        for dbox in _ensure_list(scope.get("driveBoxes"))[:MAX_COMPONENTS_PER_CATEGORY]:
            dbox_loc = str(dbox.get("location") or dbox.get("id") or "")
            _append_unique("dkus", [_normalize_drive_box(dbox)])
            _append_unique("psus", _ensure_list(dbox.get("dbps")), parent_loc=dbox_loc)
            _append_unique("encs", _ensure_list(dbox.get("encs")), parent_loc=dbox_loc)

    # Flatten nested psus / fans / bkmfs if a firmware nests them inside cbxs, dkus, or ctls
    for container_key in ("cbxs", "dkus", "ctls"):
        for parent in raw_lists.get(container_key, []):
            parent_loc = str(parent.get("location") or "")
            for sub_key in ("psus", "fans", "bkmfs"):
                _append_unique(sub_key, _ensure_list(parent.get(sub_key)), parent_loc=parent_loc)

    # Map top-level / dkcs[] sub-boards & cache modules (chbs, dkbs, lanbs, cacheMemories, cacheFlashMemories)
    # onto their owning CTL board so they appear rolled up inside Controller CTL1/CTL01 / CTL2/CTL02
    ctl_locs = [str(c.get("location") or c.get("ctlId") or f"CTL{i}") for i, c in enumerate(raw_lists["ctls"], 1)]
    if raw_lists["ctls"]:
        for scope in scopes:
            for sub_key in ("chbs", "dkbs", "lanbs", "cacheMemories", "cacheFlashMemories"):
                sub_items = _ensure_list(scope.get(sub_key))[:MAX_COMPONENTS_PER_CATEGORY]
                if not sub_items:
                    continue
                for item in sub_items:
                    loc = str(
                        item.get("location")
                        or item.get("chbId")
                        or item.get("dkbId")
                        or item.get("lanbId")
                        or item.get("id")
                        or ""
                    )
                    idx = _match_ctl_index(loc, ctl_locs)
                    target_ctl = raw_lists["ctls"][idx if idx is not None else 0]
                    existing_list = _ensure_list(target_ctl.get(sub_key))
                    existing_locs = {
                        str(
                            x.get("location")
                            or x.get("chbId")
                            or x.get("dkbId")
                            or x.get("lanbId")
                            or x.get("id")
                            or ""
                        )
                        for x in existing_list
                    }
                    if loc and loc in existing_locs:
                        continue
                    existing_list.append(item)
                    target_ctl[sub_key] = existing_list

    normalized: dict[str, Any] = {
        cat: [_project_component(cat, item) for item in items]
        for cat, items in raw_lists.items()
    }

    # Preserve system-level powerConsumption (W) and upsMode (top-level on G350 or inside dkcs[] on VSP One)
    meta: dict[str, Any] = {}
    if isinstance(root.get("system"), dict) and root["system"].get("powerConsumption") is not None:
        meta["powerConsumption"] = root["system"]["powerConsumption"]
    for scope in scopes:
        if scope.get("upsMode") and "upsMode" not in meta:
            meta["upsMode"] = str(scope["upsMode"])
    if meta:
        normalized["systemMeta"] = meta
    return normalized


def _normalize_storage_info(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize storage metadata across classic /v1 (G/E/G1500) and VSP One /simple/v1."""
    out = _pick_keys(raw, _STORAGE_KEYS)
    if not out.get("storageDeviceId") and raw.get("id") is not None:
        out["storageDeviceId"] = str(raw["id"])
    if not out.get("model"):
        for alias in ("storageSystemModel", "modelName", "productName"):
            if raw.get(alias):
                out["model"] = raw[alias]
                break
    if not out.get("dkcMicroVersion"):
        for alias in ("microcodeVersion", "firmwareVersion", "dkcMicrocodeVersion"):
            if raw.get(alias):
                out["dkcMicroVersion"] = raw[alias]
                break
    if not out.get("ctl1Ip") and raw.get("ctl1IpAddress"):
        out["ctl1Ip"] = raw["ctl1IpAddress"]
    if not out.get("ctl2Ip") and raw.get("ctl2IpAddress"):
        out["ctl2Ip"] = raw["ctl2IpAddress"]
    if not out.get("svpIp") and raw.get("svpIpAddress"):
        out["svpIp"] = raw["svpIpAddress"]
    return out


def _normalize_health_statuses(raw_payload: dict[str, Any]) -> list[dict[str, str]]:
    """Normalize VSP One /simple/v1/objects/health-status payloads into [{object, status}]."""
    entries: list[dict[str, str]] = []
    if isinstance(raw_payload.get("data"), list):
        for item in raw_payload["data"][:64]:
            if isinstance(item, dict):
                obj = str(item.get("object") or item.get("component") or item.get("name") or "").strip()
                st = str(item.get("status") or "").strip()
                if obj and st:
                    entries.append({"object": obj, "status": st})
    elif isinstance(raw_payload.get("healthStatuses"), list):
        for item in raw_payload["healthStatuses"][:64]:
            if isinstance(item, dict):
                obj = str(item.get("object") or item.get("component") or item.get("name") or "").strip()
                st = str(item.get("status") or "").strip()
                if obj and st:
                    entries.append({"object": obj, "status": st})
    else:
        for key, val in raw_payload.items():
            if isinstance(val, str) and key.lower().endswith("status"):
                entries.append({"object": key, "status": val})
            elif isinstance(val, dict) and isinstance(val.get("status"), str):
                entries.append({"object": key, "status": val["status"]})
    return entries


def _normalize_drive(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize drive fields across classic /v1 (G/E/G1500) and VSP One /simple/v1."""
    out = _pick_keys(raw, _DRIVE_KEYS)
    if not out.get("driveLocationId"):
        for alias in ("id", "location", "driveId"):
            if raw.get(alias) is not None and str(raw[alias]).strip():
                out["driveLocationId"] = str(raw[alias]).strip()
                break
    if not out.get("usageType") and raw.get("useOfTheDrive"):
        out["usageType"] = str(raw["useOfTheDrive"]).upper()
    if out.get("totalCapacity") is None:
        for alias in ("driveCapacity", "capacity", "displayDriveCapacity"):
            if raw.get(alias) is not None:
                out["totalCapacity"] = raw[alias]
                break
    if not out.get("driveTypeName"):
        for alias in ("driveInterface", "interface", "driveTypeCode"):
            if raw.get(alias):
                out["driveTypeName"] = raw[alias]
                break
    if not out.get("driveType") and raw.get("driveTypeCode"):
        out["driveType"] = raw["driveTypeCode"]
    if out.get("driveSpeed") is None and raw.get("rotationSpeed") is not None:
        out["driveSpeed"] = raw["rotationSpeed"]
    if not out.get("parityGroupId") and raw.get("poolId") is not None:
        out["parityGroupId"] = f"Pool {raw['poolId']}"
    return out


def _normalize_alert(raw: dict[str, Any], source_type: str) -> dict[str, Any]:
    """Normalize SIM/alert entries across classic /v1 and VSP One /simple/v1."""
    trimmed = _pick_keys(raw, _ALERT_KEYS)
    if not trimmed.get("alertId") and not trimmed.get("alertID") and raw.get("id") is not None:
        trimmed["alertId"] = str(raw["id"])
    if not trimmed.get("errorLevel") and raw.get("severity"):
        trimmed["errorLevel"] = raw["severity"]
    if not trimmed.get("errorDetail"):
        for alias in ("message", "description", "summary"):
            if raw.get(alias):
                trimmed["errorDetail"] = raw[alias]
                break
    if not trimmed.get("errorSection") and raw.get("category"):
        trimmed["errorSection"] = raw["category"]
    if not trimmed.get("occurenceTime") and not trimmed.get("occurrenceTime"):
        for alias in ("occurredTime", "timestamp", "time"):
            if raw.get(alias):
                trimmed["occurrenceTime"] = raw[alias]
                break
    if trimmed.get("referenceCode") is None and raw.get("simCode") is not None:
        trimmed["referenceCode"] = raw["simCode"]
    if "actionCodes" in trimmed:
        trimmed["actionCodes"] = [
            _pick_keys(ac, _ACTION_CODE_KEYS)
            for ac in _ensure_list(trimmed["actionCodes"])[:MAX_ACTION_CODES_PER_ALERT]
        ]
    if not trimmed.get("location"):
        trimmed["location"] = source_type
    trimmed["alertSourceType"] = source_type
    return trimmed


def _normalize_port(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize FC/iSCSI/NVMe port entries and login lists across classic /v1 and VSP One /simple/v1."""
    out = _pick_keys(raw, _PORT_KEYS)
    if not out.get("portId") and raw.get("id") is not None:
        out["portId"] = str(raw["id"]).strip()
    if "portAttributes" in out and isinstance(out["portAttributes"], str):
        out["portAttributes"] = [out["portAttributes"]]
    if "logins" in raw:
        logins: list[dict[str, Any]] = []
        for entry in _ensure_list(raw.get("logins"))[:MAX_LOGINS_PER_PORT]:
            proj = _pick_keys(entry, _LOGIN_KEYS)
            if not proj.get("loginWwn") and entry.get("wwn"):
                proj["loginWwn"] = entry["wwn"]
            if not proj.get("wwnNickName") and entry.get("nickname"):
                proj["wwnNickName"] = entry["nickname"]
            logins.append(proj)
        out["logins"] = logins
    return out


def _fetch_alerts(
    client: HitachiVSPRESTClient,
    alert_types: Sequence[str],
) -> dict[str, Any]:
    """Query SIM alerts across configured Hitachi alert types (classic /v1) or VSP One /simple/v1."""
    all_alerts: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str, str]] = set()
    queried_types: list[str] = []
    skipped_types: list[str] = []
    permission_denied_types: list[str] = []
    truncated = False
    page_size = 100

    if client.active_api_mode == "vsp_one_simple":
        resp = client.get("alerts", optional=True)
        if resp is not None:
            queried_types.append("SYSTEM")
            entries = _ensure_list(resp.get("data"))
            if len(entries) > MAX_ALERTS_PER_TYPE:
                entries = entries[:MAX_ALERTS_PER_TYPE]
                truncated = True
            for entry in entries:
                trimmed = _normalize_alert(entry, "SYSTEM")
                dedup_key = (
                    str(trimmed.get("alertIndex") or ""),
                    str(trimmed.get("alertId") or trimmed.get("alertID") or ""),
                    str(trimmed.get("referenceCode") or ""),
                    str(trimmed.get("occurenceTime") or trimmed.get("occurrenceTime") or ""),
                )
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)
                all_alerts.append(trimmed)
        elif client.last_status_code == 403:
            permission_denied_types.append("SYSTEM")
        else:
            skipped_types.append("SYSTEM")
        return {
            "queried_types": queried_types,
            "skipped_types": skipped_types,
            "permission_denied_types": permission_denied_types,
            "truncated": truncated,
            "alerts": all_alerts,
        }

    for atype in alert_types:
        if client.budget_exhausted:
            break
        start = 1
        fetched_for_type = 0
        type_succeeded = False
        type_denied = False

        while fetched_for_type < MAX_ALERTS_PER_TYPE and not client.budget_exhausted:
            count = min(page_size, MAX_ALERTS_PER_TYPE - fetched_for_type)
            resp = client.get(
                "alerts",
                params={"type": atype, "start": start, "count": count},
                optional=True,
            )
            if resp is None:
                if client.last_status_code == 403:
                    type_denied = True
                break
            type_succeeded = True
            entries = _ensure_list(resp.get("data"))
            if not entries:
                break
            for entry in entries:
                trimmed = _normalize_alert(entry, atype)
                dedup_key = (
                    str(trimmed.get("alertIndex") or ""),
                    str(trimmed.get("alertId") or trimmed.get("alertID") or ""),
                    str(trimmed.get("referenceCode") or ""),
                    str(trimmed.get("occurenceTime") or trimmed.get("occurrenceTime") or ""),
                )
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)
                all_alerts.append(trimmed)
            fetched_for_type += len(entries)
            if len(entries) < count:
                break
            start += len(entries)
            if fetched_for_type >= MAX_ALERTS_PER_TYPE:
                truncated = True
                break

        if type_succeeded:
            queried_types.append(atype)
        elif type_denied:
            permission_denied_types.append(atype)
            # HTTP 403 (KART40056-E) on /alerts is a role-level RBAC denial; avoid 3 extra guaranteed-403 calls
            if not queried_types:
                idx = alert_types.index(atype)
                for rest_type in alert_types[idx + 1 :]:
                    if rest_type not in permission_denied_types:
                        permission_denied_types.append(rest_type)
                break
        else:
            skipped_types.append(atype)

    return {
        "queried_types": queried_types,
        "skipped_types": skipped_types,
        "permission_denied_types": permission_denied_types,
        "truncated": truncated,
        "alerts": all_alerts,
    }


def _fetch_host_group_map(client: HitachiVSPRESTClient) -> dict[str, tuple[str, str]]:
    """Fetch hostGroupId -> (hostGroupName, hostMode) mapping via GET /host-groups (optional, single call)."""
    if client.budget_exhausted:
        return {}
    resp = client.get("host-groups", optional=True)
    if resp is None:
        return {}
    hg_map: dict[str, tuple[str, str]] = {}
    for entry in _ensure_list(resp.get("data"))[:MAX_HOST_GROUPS]:
        hg_id = str(entry.get("hostGroupId") or "").strip()
        if not hg_id:
            port_id = str(entry.get("portId") or "").strip()
            hg_num = entry.get("hostGroupNumber")
            if port_id and hg_num is not None and not isinstance(hg_num, bool):
                hg_id = f"{port_id},{hg_num}"
        if not hg_id:
            continue
        hg_name = str(entry.get("hostGroupName") or "").strip()
        hg_mode = str(entry.get("hostMode") or "").strip()
        if hg_name or hg_mode:
            hg_map[hg_id] = (hg_name, hg_mode)
    return hg_map


def _fetch_ports(client: HitachiVSPRESTClient, *, fetch_logins: bool = False) -> list[dict[str, Any]] | None:
    """Fetch FC / Host ports (optional ?detailInfoType=logins + host-group name resolution when enabled)."""
    resp = None
    if fetch_logins:
        resp = client.get("ports", params={"detailInfoType": "logins"}, optional=True)
    if resp is None and not client.budget_exhausted:
        resp = client.get("ports", optional=True)
    if resp is None:
        return None
    entries = _ensure_list(resp.get("data"))[:MAX_PORTS]
    ports = [_normalize_port(p) for p in entries]

    # Enrich login entries with human-readable hostGroupName & hostMode via a single GET /host-groups
    if fetch_logins and not client.budget_exhausted and any(p.get("logins") for p in ports):
        hg_map = _fetch_host_group_map(client)
        if hg_map:
            for port in ports:
                for lg in port.get("logins") or ():
                    hg_id = str(lg.get("hostGroupId") or "").strip()
                    if hg_id and hg_id in hg_map:
                        hg_name, hg_mode = hg_map[hg_id]
                        if hg_name and not lg.get("hostGroupName"):
                            lg["hostGroupName"] = hg_name
                        if hg_mode and not lg.get("hostMode"):
                            lg["hostMode"] = hg_mode
    return ports


def _extract_valid_api_ip(raw: Any) -> str | None:
    """Validate an untrusted IP address reported by the storage API for safe TCP probing."""
    if raw is None:
        return None
    candidate = str(raw).strip()
    if not candidate:
        return None
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if "/" in candidate:
        candidate = candidate.split("/", 1)[0].strip()
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0].strip()
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
    # so they cannot bypass loopback / link-local / reserved checks.
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if (
        ip_obj.is_unspecified
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        return None
    return str(ip_obj)


def _strip_brackets(host: str) -> str:
    return host[1:-1] if host.startswith("[") and host.endswith("]") else host


def _probe_tcp_target(address: str, port: int, timeout: float) -> dict[str, Any]:
    """Perform a non-intrusive pure-Python TCP connect probe against a validated management target."""
    t0 = time.monotonic()
    try:
        with socket.create_connection((address, port), timeout=timeout):
            latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "reachable": True,
            "latency_ms": latency_ms,
            "error": "",
        }
    except OSError as exc:
        return {
            "reachable": False,
            "latency_ms": None,
            "error": _sanitize_log_text(str(exc), 160),
        }


def _probe_mgmt_reachability(
    system_info: dict[str, Any],
    *,
    primary_host: str,
    secondary_host: str | None,
    targets: Sequence[str],
    port: int,
    timeout: int,
    deadline: float,
    log_fn: Any,
) -> list[dict[str, Any]]:
    """Actively verify TCP reachability of CTL1 / CTL2 / SVP management endpoints (in parallel)."""
    rem = deadline - 2.0 - time.monotonic()
    if rem < 0.5:
        log_fn("Runtime budget reached; skipping TCP reachability probes.")
        return []

    probe_jobs: list[tuple[str, str, str]] = []
    for target in targets:
        address: str | None = None
        source = ""
        if target == "CTL1":
            address = _extract_valid_api_ip(system_info.get("ctl1Ip"))
            source = "api"
            if not address:
                address = _strip_brackets(primary_host)
                source = "configured"
        elif target == "CTL2":
            address = _extract_valid_api_ip(system_info.get("ctl2Ip"))
            source = "api"
            if not address and secondary_host:
                address = _strip_brackets(secondary_host)
                source = "configured"
        elif target == "SVP":
            address = _extract_valid_api_ip(system_info.get("svpIp"))
            source = "api"

        if not address:
            log_fn(f"No valid management IP/host available for {target}; skipping reachability probe.")
            continue
        probe_jobs.append((target, address, source))

    if not probe_jobs:
        return []

    eff_timeout = max(0.5, min(float(timeout), rem))

    def _run_job(job: tuple[str, str, str]) -> dict[str, Any]:
        target, address, source = job
        log_fn(f"TCP reachability probe {target} ({address}:{port}, timeout={eff_timeout:.1f}s)")
        probe = _probe_tcp_target(address, port, eff_timeout)
        return {
            "target": target,
            "address": address,
            "port": port,
            "source": source,
            "reachable": probe["reachable"],
            "latency_ms": probe["latency_ms"],
            "error": probe["error"],
        }

    if len(probe_jobs) == 1:
        return [_run_job(probe_jobs[0])]

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(probe_jobs)) as pool:
        return list(pool.map(_run_job, probe_jobs))


def _emit_section(name: str, payload: Any) -> None:
    if payload is None:
        return
    serialized = (
        json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
        .replace("\r", "")
        .replace("\n", "")
    )
    sys.stdout.write(f"<<<hitachi_vsp_rest_{name}:sep(0)>>>\n")
    sys.stdout.write(serialized + "\n")


def _resolve_allowed_password_store_path(pw_file: str) -> str | None:
    """Resolve and jail a password store path strictly to regular files inside $OMD_ROOT/var/check_mk."""
    omd_root = os.environ.get("OMD_ROOT")
    if not omd_root:
        return None
    allowed_dir = os.path.realpath(os.path.join(omd_root, "var", "check_mk"))
    resolved_file = os.path.realpath(pw_file)
    try:
        if os.path.commonpath([allowed_dir, resolved_file]) != allowed_dir:
            return None
        st = os.stat(resolved_file)
        if not stat.S_ISREG(st.st_mode):
            return None
        return resolved_file
    except (ValueError, OSError):
        return None


def _is_allowed_password_store_path(pw_file: str) -> bool:
    """Return True if pw_file resolves to a regular file inside $OMD_ROOT/var/check_mk."""
    return _resolve_allowed_password_store_path(pw_file) is not None


def _resolve_password(password: str | None, password_id: str | None) -> str:
    """Resolve password securely from Checkmk Password Store (--password-id) or CLI (--password)."""
    if password is not None:
        return password
    if not password_id:
        raise RuntimeError("Either --password-id or --password must be provided.")

    # Validate file path jail up front whenever the "<id>:<path>" format is supplied
    resolved_pw_file: str | None = None
    if ":" in password_id:
        pw_id, pw_file = password_id.split(":", 1)
        resolved_pw_file = _resolve_allowed_password_store_path(pw_file) if pw_id else None
        if not pw_id or resolved_pw_file is None:
            raise RuntimeError("Rejected password store reference outside Checkmk site var/check_mk.")
    else:
        pw_id = ""

    # 1. Checkmk 2.5+ password store API
    try:
        from cmk.password_store.v1_unstable import dereference_secret  # type: ignore[import-not-found]

        secret = dereference_secret(password_id)
        return secret.reveal() if hasattr(secret, "reveal") else str(secret)
    except Exception:  # noqa: BLE001
        pass

    # 2. Checkmk 2.3 / 2.4 password store helper (path already jailed above)
    if pw_id and resolved_pw_file is not None:
        try:
            from pathlib import Path
            from cmk.utils import password_store  # type: ignore[import-not-found]

            if hasattr(password_store, "load"):
                store = password_store.load(Path(resolved_pw_file))
                if pw_id in store:
                    val = store[pw_id]
                    return val.reveal() if hasattr(val, "reveal") else str(val)
            if hasattr(password_store, "extract"):
                extracted = password_store.extract(pw_id)
                if extracted is not None:
                    return extracted.reveal() if hasattr(extracted, "reveal") else str(extracted)
        except Exception:  # noqa: BLE001
            pass

        # 3. Direct fallback for unencrypted Checkmk merged password store ("id:secret")
        # Open with O_NOFOLLOW + fstat verification to prevent symlink/TOCTOU races.
        fd: int | None = None
        try:
            open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(resolved_pw_file, open_flags)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                os.close(fd)
                fd = None
            else:
                with os.fdopen(fd, "r", encoding="utf-8") as fh:
                    fd = None
                    for line in fh:
                        if ":" in line:
                            key, val = line.rstrip("\r\n").split(":", 1)
                            if key == pw_id:
                                return val
        except OSError:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass

    raise RuntimeError("Failed to resolve password from Checkmk password store reference.")


def _load_learned_peer_host(lock_dir: str | None) -> str | None:
    """Safely load a previously learned CTL2 peer IP from the owner-only Checkmk cache dir."""
    if not lock_dir:
        return None
    peer_path = os.path.join(lock_dir, "peer.json")
    fd: int | None = None
    try:
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(peer_path, open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_size > 4096:
            os.close(fd)
            return None
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = None
            data = json.load(fh)
    except (OSError, ValueError):
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        return None

    if not isinstance(data, dict):
        return None
    ts = data.get("ts")
    if (
        not isinstance(ts, (int, float))
        or isinstance(ts, bool)
        or not math.isfinite(float(ts))
        or (time.time() - float(ts)) > PEER_CACHE_MAX_AGE_SEC
    ):
        return None
    valid_ip = _extract_valid_api_ip(data.get("peer_ip"))
    if not valid_ip:
        return None
    return _format_and_validate_host(valid_ip)


def _save_learned_peer_host(lock_dir: str | None, primary_host: str, system_info: dict[str, Any]) -> None:
    """Atomically persist the API-reported peer controller IP (e.g. ctl2Ip) for optional auto-failover."""
    if not lock_dir:
        return
    primary_clean = _strip_brackets(primary_host)
    ctl1_ip = _extract_valid_api_ip(system_info.get("ctl1Ip"))
    ctl2_ip = _extract_valid_api_ip(system_info.get("ctl2Ip"))

    peer_ip: str | None = None
    if ctl2_ip and ctl2_ip != primary_clean:
        peer_ip = ctl2_ip
    elif ctl2_ip and primary_clean == ctl2_ip and ctl1_ip and ctl1_ip != primary_clean:
        peer_ip = ctl1_ip
    if not peer_ip:
        return

    peer_path = os.path.join(lock_dir, "peer.json")
    tmp_path: str | None = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".peer_", suffix=".tmp", dir=lock_dir)
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"peer_ip": peer_ip, "ts": int(time.time())}, fh)
        os.replace(tmp_path, peer_path)
        tmp_path = None
    except OSError:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Checkmk Special Agent for Hitachi VSP REST API (Hardware & SIM Monitoring)"
    )
    parser.add_argument("host", help="Primary GUM controller hostname or IP address (e.g. CTL1)")
    parser.add_argument(
        "--secondary-host",
        default="",
        help="Optional secondary GUM controller hostname or IP address for automatic failover (e.g. CTL2)",
    )
    parser.add_argument(
        "--auto-failover",
        action="store_true",
        help="Optional: remember API-reported CTL2 peer IP in Checkmk site cache for automatic CTL1->CTL2 failover without static IPs in WATO",
    )
    parser.add_argument("--username", required=True, help="REST API username (read-only recommended)")
    pw_group = parser.add_mutually_exclusive_group(required=True)
    pw_group.add_argument(
        "--password-id",
        default=None,
        help="Checkmk Password Store reference (secure, avoids plaintext in process list)",
    )
    pw_group.add_argument(
        "--password",
        default=None,
        help="REST API password (for manual CLI testing)",
    )
    parser.add_argument(
        "--protocol",
        choices=("https", "http"),
        default="https",
        help="HTTP protocol (default: https)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=443,
        help="TCP port (default: 443 for embedded VSP G350 GUM; 23451 for external Configuration Manager)",
    )
    parser.add_argument(
        "--no-cert-check",
        action="store_true",
        help="Disable TLS certificate verification",
    )
    parser.add_argument(
        "--tls-min-version",
        choices=("tls12", "tls13", "legacy"),
        default="tls12",
        help="Minimum TLS version (tls12 default, tls13 strict, legacy allows older TLS for testing)",
    )
    parser.add_argument(
        "--api-mode",
        choices=("auto", "classic", "vsp_one_simple"),
        default="auto",
        help="Hitachi REST API flavor: auto (default: /v1 with fallback to VSP One /simple/v1), classic, or vsp_one_simple",
    )
    parser.add_argument(
        "--storage-device-id",
        default="",
        help="Optional explicit storageDeviceId (e.g. 882000123456 or 800000123456 for G1500 via CM); auto-discovered if omitted",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=15,
        help="HTTP request timeout in seconds per call (default: 15)",
    )
    parser.add_argument(
        "--max-runtime",
        type=int,
        default=50,
        help="Maximum total agent runtime in seconds before clean logout (default: 50)",
    )
    parser.add_argument(
        "--max-sessions",
        type=int,
        default=2,
        help="Maximum concurrent REST sessions per storage system (1..3, default: 2)",
    )
    parser.add_argument(
        "--alert-types",
        default=",".join(DEFAULT_ALERT_TYPES),
        help="Comma-separated Hitachi alert locations to query (CTL1,CTL2,DKC,DKU)",
    )
    parser.add_argument(
        "--sections",
        default=",".join(DEFAULT_SECTIONS),
        help="Comma-separated list of sections to fetch (system,components,drives,alerts,ports)",
    )
    parser.add_argument(
        "--fetch-port-logins",
        action="store_true",
        help="Query /ports?detailInfoType=logins (opt-in; can be slow on some G-series firmwares)",
    )
    parser.add_argument(
        "--check-mgmt-reachability",
        action="store_true",
        help="Actively probe TCP reachability of management endpoints (CTL1, CTL2, optional SVP)",
    )
    parser.add_argument(
        "--mgmt-reachability-port",
        type=int,
        default=443,
        help="TCP port for management reachability probe (1..65535, default: 443)",
    )
    parser.add_argument(
        "--mgmt-reachability-timeout",
        type=int,
        default=3,
        help="TCP connect timeout in seconds per management target (1..15, default: 3)",
    )
    parser.add_argument(
        "--mgmt-reachability-targets",
        default=",".join(DEFAULT_MGMT_TARGETS),
        help="Comma-separated management targets to probe (CTL1,CTL2,SVP; default: CTL1,CTL2)",
    )
    parser.add_argument("--debug", action="store_true", help="Enable verbose debug logging to stderr")
    return parser.parse_args(argv)


def _connect_with_failover(
    primary_host: str,
    secondary_host: str | None,
    username: str,
    password: str,
    *,
    protocol: str,
    port: int,
    verify_ssl: bool,
    tls_min_version: str,
    api_mode: str,
    timeout: int,
    max_runtime: int,
    deadline: float,
    explicit_storage_id: str | None,
    debug: bool,
    on_client_created: Any = None,
) -> tuple[HitachiVSPRESTClient, dict[str, Any], bool, str]:
    """Connect and authenticate against primary GUM controller, failing over to secondary if needed."""
    candidates: list[tuple[str, bool]] = [(primary_host, False)]
    if secondary_host and secondary_host != primary_host:
        candidates.append((secondary_host, True))

    primary_error = ""
    last_error: Exception | None = None
    connect_secrets: tuple[str, ...] = (
        (password, base64.b64encode(f"{username}:{password}".encode()).decode("ascii"))
        if password
        else ()
    )

    for target_host, is_failover in candidates:
        client = HitachiVSPRESTClient(
            host=target_host,
            username=username,
            password=password,
            protocol=protocol,
            port=port,
            verify_ssl=verify_ssl,
            tls_min_version=tls_min_version,
            api_mode=api_mode,
            timeout=timeout,
            max_runtime=max_runtime,
            deadline=deadline,
            debug=debug,
        )
        if on_client_created is not None:
            on_client_created(client)
        try:
            storage_summary = client.discover_storage(explicit_storage_id=explicit_storage_id)
            client.login()
            return client, storage_summary, is_failover, primary_error
        except _AuthError:
            client.logout()
            if on_client_created is not None:
                on_client_created(None)
            raise
        except Exception as exc:  # noqa: BLE001
            client.logout()
            if on_client_created is not None:
                on_client_created(None)
            last_error = exc
            if not is_failover:
                primary_error = _sanitize_log_text(_redact_secrets(str(exc), connect_secrets), 200)
                if len(candidates) > 1 and debug:
                    sys.stderr.write(
                        f"[hitachi_vsp_rest] Primary controller '{primary_host}' failed "
                        f"({primary_error}); failing over to secondary '{secondary_host}'...\n"
                    )

    safe_last_err = _sanitize_log_text(_redact_secrets(str(last_error), connect_secrets), 200)
    raise RuntimeError(
        "Failed to connect to Hitachi VSP REST API"
        + (f" (primary: {primary_error}; secondary: {safe_last_err})" if secondary_host else f": {safe_last_err}")
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)

    try:
        primary_host = _format_and_validate_host(args.host)
        secondary_host = (
            _format_and_validate_host(args.secondary_host)
            if args.secondary_host.strip()
            else None
        )
        if not (1 <= args.port <= 65535):
            raise ValueError(f"Invalid TCP port (must be 1..65535): {args.port}")
        if not (1 <= args.timeout <= 120):
            raise ValueError(f"Invalid timeout (must be 1..120s): {args.timeout}")
        if not (10 <= args.max_runtime <= 300):
            raise ValueError(f"Invalid max-runtime (must be 10..300s): {args.max_runtime}")
        if not (1 <= args.max_sessions <= MAX_CONCURRENT_SESSIONS_HARD_CAP):
            raise ValueError(f"Invalid max-sessions (must be 1..{MAX_CONCURRENT_SESSIONS_HARD_CAP})")
        if not (1 <= args.mgmt_reachability_port <= 65535):
            raise ValueError(f"Invalid mgmt-reachability-port (must be 1..65535): {args.mgmt_reachability_port}")
        if not (1 <= args.mgmt_reachability_timeout <= 15):
            raise ValueError(f"Invalid mgmt-reachability-timeout (must be 1..15s): {args.mgmt_reachability_timeout}")
        explicit_storage_id = (
            _validate_storage_device_id(args.storage_device_id)
            if args.storage_device_id.strip()
            else None
        )

        alert_types: list[str] = []
        for raw_t in args.alert_types.split(","):
            t = raw_t.strip().upper()
            if not t:
                continue
            if t not in _VALID_ALERT_TYPES:
                raise ValueError(
                    f"Invalid alert type {t!r}. Allowed: {', '.join(sorted(_VALID_ALERT_TYPES))}"
                )
            if t not in alert_types:
                alert_types.append(t)
        if not alert_types:
            alert_types = list(DEFAULT_ALERT_TYPES)

        mgmt_targets: list[str] = []
        for raw_mt in args.mgmt_reachability_targets.split(","):
            mt = raw_mt.strip().upper()
            if not mt:
                continue
            if mt not in _VALID_MGMT_TARGETS:
                raise ValueError(
                    f"Invalid mgmt reachability target {mt!r}. Allowed: {', '.join(sorted(_VALID_MGMT_TARGETS))}"
                )
            if mt not in mgmt_targets:
                mgmt_targets.append(mt)
        if not mgmt_targets:
            mgmt_targets = list(DEFAULT_MGMT_TARGETS)

        enabled_sections: set[str] = set()
        for raw_s in args.sections.split(","):
            sec = raw_s.strip().lower()
            if not sec:
                continue
            if sec not in _VALID_SECTIONS:
                raise ValueError(
                    f"Invalid section {sec!r}. Allowed: {', '.join(ALL_SECTIONS)}"
                )
            enabled_sections.add(sec)
        if not enabled_sections:
            enabled_sections = set(DEFAULT_SECTIONS)

        password = _resolve_password(args.password, args.password_id)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(
            f"Configuration error: {_sanitize_log_text(_redact_secrets(str(exc), (args.password,)))}\n"
        )
        return 1

    deadline = time.monotonic() + args.max_runtime
    host_key = hashlib.sha256(
        f"{primary_host}:{args.port}:{explicit_storage_id or ''}".encode()
    ).hexdigest()[:16]
    lock_dir = _get_lock_dir(host_key)

    def _slot_log(msg: str) -> None:
        if args.debug:
            sys.stderr.write(f"[hitachi_vsp_rest] {_sanitize_log_text(msg, 300)}\n")

    slot = _StorageSessionSlot(lock_dir, args.max_sessions, deadline, _slot_log)
    active_client_ref: list[HitachiVSPRESTClient | None] = [None]
    redaction_secrets: list[str] = []
    if password:
        redaction_secrets.append(password)
        redaction_secrets.append(base64.b64encode(f"{args.username}:{password}".encode()).decode("ascii"))
    if args.password:
        redaction_secrets.append(args.password)

    def _set_active_client(c: HitachiVSPRESTClient | None) -> None:
        active_client_ref[0] = c

    def _handle_signal(signum: int, _frame: Any) -> None:
        # Defer network logout and lock release to main()'s finally block to avoid
        # reentrant I/O or urllib3 pool lock deadlocks inside the signal handler.
        raise SystemExit(128 + signum)

    prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)
    prev_sigint = signal.signal(signal.SIGINT, _handle_signal)

    try:
        slot.acquire()
        effective_secondary = secondary_host
        if not effective_secondary and args.auto_failover:
            learned_peer = _load_learned_peer_host(lock_dir)
            if learned_peer and learned_peer != primary_host:
                effective_secondary = learned_peer
                _slot_log(f"Loaded API-discovered secondary controller '{effective_secondary}' for auto-failover.")

        client, storage_summary, failover_active, primary_error = _connect_with_failover(
            primary_host=primary_host,
            secondary_host=effective_secondary,
            username=args.username,
            password=password,
            protocol=args.protocol,
            port=args.port,
            verify_ssl=not args.no_cert_check,
            tls_min_version=args.tls_min_version,
            api_mode=args.api_mode,
            timeout=args.timeout,
            max_runtime=args.max_runtime,
            deadline=deadline,
            explicit_storage_id=explicit_storage_id,
            debug=args.debug,
            on_client_created=_set_active_client,
        )
        password = ""

        # 1. Hardware Components (fetched first so powerConsumption/upsMode can enrich Storage System)
        normalized_components: dict[str, Any] | None = None
        if "components" in enabled_sections and not client.budget_exhausted:
            comp_resp = client.get("components/instance", optional=True)
            if comp_resp is None and client.active_api_mode == "classic" and not client.budget_exhausted:
                comp_resp = client.get(
                    "components/instance",
                    params={"componentOption": "class"},
                    optional=True,
                )
            if comp_resp is not None:
                normalized_components = _normalize_components(comp_resp)

        # 2. Storage System info (also collected when reachability probing or auto-failover needs ctl1Ip/ctl2Ip/svpIp)
        system_info = dict(storage_summary)
        if "system" in enabled_sections or args.check_mgmt_reachability or args.auto_failover:
            detail_resp = client.get("", optional=True)
            if isinstance(detail_resp, dict):
                if isinstance(detail_resp.get("data"), list) and detail_resp["data"] and isinstance(detail_resp["data"][0], dict):
                    system_info.update(_normalize_storage_info(detail_resp["data"][0]))
                else:
                    system_info.update(_normalize_storage_info(detail_resp))
            if client.active_api_mode == "vsp_one_simple" and not client.budget_exhausted:
                health_resp = client.get("health-status", optional=True)
                if isinstance(health_resp, dict):
                    health_items = _normalize_health_statuses(health_resp)
                    if health_items:
                        system_info["healthStatuses"] = health_items

            if normalized_components and isinstance(normalized_components.get("systemMeta"), dict):
                sys_meta = normalized_components["systemMeta"]
                if sys_meta.get("powerConsumption") is not None:
                    system_info["powerConsumption"] = sys_meta["powerConsumption"]
                if sys_meta.get("upsMode"):
                    system_info["upsMode"] = sys_meta["upsMode"]

            if args.auto_failover and not failover_active:
                _save_learned_peer_host(lock_dir, primary_host, system_info)

            if client.storage_device_id:
                system_info["storageDeviceId"] = client.storage_device_id
            system_info["apiMode"] = client.active_api_mode
            system_info["connectedHost"] = client.host
            system_info["primaryHost"] = primary_host
            system_info["secondaryHost"] = effective_secondary or ""
            system_info["failoverActive"] = failover_active
            if primary_error:
                system_info["primaryError"] = primary_error
            if "system" in enabled_sections:
                _emit_section("system", system_info)

        if normalized_components is not None:
            _emit_section("components", normalized_components)

        # 3. Physical Drives
        if "drives" in enabled_sections and not client.budget_exhausted:
            drives_resp = client.get("drives", optional=True)
            if drives_resp is not None:
                drives_list = [
                    _normalize_drive(d)
                    for d in _ensure_list(drives_resp.get("data"))[:MAX_DRIVES]
                ]
                _emit_section("drives", drives_list)

        # 4. SIM Alerts
        if "alerts" in enabled_sections and not client.budget_exhausted:
            alerts_payload = _fetch_alerts(client, alert_types)
            _emit_section("alerts", alerts_payload)

        # 5. Optional FC / Host Ports & Host Logins (opt-in)
        if "ports" in enabled_sections and not client.budget_exhausted:
            ports_list = _fetch_ports(client, fetch_logins=args.fetch_port_logins)
            if ports_list is not None:
                _emit_section("ports", ports_list)

        # 6. Optional Management Controller TCP Reachability Probe (CTL1 / CTL2 / SVP, opt-in)
        if args.check_mgmt_reachability:
            probe_results = _probe_mgmt_reachability(
                system_info,
                primary_host=primary_host,
                secondary_host=effective_secondary,
                targets=mgmt_targets,
                port=args.mgmt_reachability_port,
                timeout=args.mgmt_reachability_timeout,
                deadline=deadline,
                log_fn=client._log,  # noqa: SLF001
            )
            if probe_results:
                _emit_section("mgmt_reachability", probe_results)

        sys.stdout.flush()
        return 0
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            os.close(devnull)
        except OSError:
            pass
        return 0
    except Exception as exc:  # noqa: BLE001
        all_secrets = list(redaction_secrets)
        if active_client_ref[0] is not None:
            all_secrets.extend(active_client_ref[0]._redaction_tokens)  # noqa: SLF001
        sys.stderr.write(
            f"Hitachi VSP REST agent error: {_sanitize_log_text(_redact_secrets(str(exc), all_secrets))}\n"
        )
        return 1
    finally:
        password = ""
        if active_client_ref[0] is not None:
            active_client_ref[0].logout()
            active_client_ref[0] = None
        redaction_secrets.clear()
        slot.release()
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)


if __name__ == "__main__":
    sys.exit(main())
