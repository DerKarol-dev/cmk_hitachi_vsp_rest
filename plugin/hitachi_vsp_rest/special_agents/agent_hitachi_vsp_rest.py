#!/usr/bin/env python3
"""Special Agent for monitoring Hitachi VSP hardware health and SIM alerts via REST API.

Targets the native embedded GUM Platform REST API (/ConfigurationManager/v1) on
Hitachi VSP G350 / G370 / G700 / G900 / E-series controllers directly (no external
Ops Center Configuration Manager and no raidcom/CCI server required), while also
remaining compatible with external Configuration Manager endpoints (e.g. port 23451).

Features:
- Automatic CTL1 -> CTL2 controller failover
- Clean session lifecycle (POST .../sessions -> DELETE .../sessions/{sessionId})
- SIGTERM/SIGINT-safe session logout and global runtime budget
- Inter-process flock concurrency cap per storage system
- Checkmk Password Store support, CA bundle integration, and CVE-2025-66418/66471 hardening
- Pure hardware health & SIM monitoring (no performance/capacity polling)
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import signal
import ssl
import stat
import sys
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
MAX_COMPONENTS_PER_CATEGORY = 512
MAX_DRIVES = 2048
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\u2028\u2029]+")
_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$"
)
_STORAGE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
_SESSION_ID_RE = re.compile(r"^[0-9]{1,12}$")
_SESSION_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/=-]{8,512}$")
_VALID_ALERT_TYPES = frozenset({"CTL1", "CTL2", "DKC", "DKU"})
_VALID_TLS_VERSIONS = frozenset({"tls12", "tls13", "legacy"})

DEFAULT_SECTIONS = (
    "system",
    "components",
    "drives",
    "alerts",
)
DEFAULT_ALERT_TYPES = ("CTL1", "CTL2", "DKC", "DKU")

_STORAGE_KEYS = frozenset(
    {
        "storageDeviceId",
        "model",
        "serialNumber",
        "dkcMicroVersion",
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
_CTL_KEYS = frozenset(
    {
        "ctlId",
        "id",
        "location",
        "type",
        "status",
        "temperature",
        "temperatureStatus",
        "partNumber",
        "serialNumber",
        "chbs",
        "dkbs",
        "lanbs",
    }
)
_SUBBOARD_KEYS = frozenset({"chbId", "dkbId", "lanbId", "id", "location", "type", "status"})
_PSU_KEYS = frozenset(
    {"psuId", "id", "location", "parentLocation", "type", "status", "inputPowerStatus", "partNumber", "serialNumber"}
)
_FAN_KEYS = frozenset({"fanId", "id", "location", "parentLocation", "type", "status", "partNumber"})
_BKMF_KEYS = frozenset(
    {"bkmfId", "id", "location", "parentLocation", "type", "status", "batteryStatus", "aclfInstalled", "batteries"}
)
_BATTERY_KEYS = frozenset({"location", "life", "status"})
_BOX_KEYS = frozenset(
    {"cbxId", "dkuId", "encId", "id", "location", "boxType", "type", "status", "drivesCount", "partNumber", "serialNumber"}
)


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


class HitachiVSPRESTClient:
    """HTTP/HTTPS REST client for Hitachi VSP ConfigurationManager/v1 (embedded GUM or external CM)."""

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
        if not username or any(ch in username for ch in ("\r", "\n", "\x00")):
            raise ValueError("Invalid username: must be non-empty and contain no control characters.")

        self.host = validated_host
        self.base_url = f"{protocol}://{validated_host}:{port}"
        self.api_root = f"{self.base_url}/ConfigurationManager/v1"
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

    def _log(self, msg: str) -> None:
        if self.debug:
            elapsed = time.monotonic() - self.start_mono
            sys.stderr.write(f"[hitachi_vsp_rest +{elapsed:5.2f}s] {_sanitize_log_text(msg, 300)}\n")

    def remaining_budget(self, reserve: float = 3.0) -> float:
        return self.deadline - reserve - time.monotonic()

    def _read_limited(
        self,
        resp: requests.Response,
        max_bytes: int,
        context: str,
        *,
        enforce_deadline: bool = True,
    ) -> bytes:
        """Read response with strict size/time/redirect caps (CVE-2025-66418/66471, CVE-2026-21441/44431)."""
        # Never drain or decompress redirect bodies (mitigates CVE-2026-21441 & CVE-2026-44431)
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

        raw_chunks = bytearray()
        for chunk in resp.raw.stream(65536, decode_content=False):
            if enforce_deadline and time.monotonic() > self.deadline:
                raise RuntimeError(f"{context} exceeded global runtime deadline while reading response")
            if not chunk:
                continue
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
        """Discover the storageDeviceId via GET /ConfigurationManager/v1/objects/storages."""
        if explicit_storage_id:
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
            self._log("GET /objects/storages returned 401; retrying with Basic Auth.")
            with self.session.get(
                url,
                auth=(self.username, self.password),
                verify=self.verify_ssl,
                timeout=req_timeout,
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
        if status_code != 200:
            err_msg = _sanitize_log_text(raw_body.decode("utf-8", errors="replace"))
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
        self.storage_device_id = _validate_storage_device_id(raw_id)
        self._log(
            f"Discovered storage {self.storage_device_id} "
            f"(model={entry.get('model', 'unknown')}, {dur:.2f}s)."
        )
        return _pick_keys(entry, _STORAGE_KEYS)

    def login(self) -> None:
        """Create a Hitachi REST session and store its Session token."""
        if not self.storage_device_id:
            raise RuntimeError("storageDeviceId must be discovered before login.")
        url = f"{self.api_root}/objects/storages/{self.storage_device_id}/sessions"
        rem = self.remaining_budget()
        if rem < 2.0:
            raise RuntimeError("Global runtime budget exhausted before login.")
        req_timeout = (min(float(self.timeout), 10.0, rem), min(float(self.timeout), rem))
        t0 = time.monotonic()
        self._log(f"POST {url}")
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

        dur = time.monotonic() - t0
        if status_code in (401, 403):
            self.password = ""
            raise _AuthError(
                f"Login rejected by {self.base_url} (HTTP {status_code} in {dur:.2f}s)."
            )
        if status_code not in (200, 201):
            err_msg = _sanitize_log_text(raw_body.decode("utf-8", errors="replace"))
            raise RuntimeError(
                f"Login failed on {self.base_url} (HTTP {status_code} in {dur:.2f}s): {err_msg}"
            )

        try:
            data = json.loads(raw_body.decode("utf-8"))
        except ValueError as exc:
            raise RuntimeError("Login succeeded but returned invalid JSON.") from exc

        token = str(data.get("token") or "").strip() if isinstance(data, dict) else ""
        raw_sess_id = data.get("sessionId") if isinstance(data, dict) else None
        if not token or raw_sess_id is None or isinstance(raw_sess_id, bool):
            raise RuntimeError("Login response did not contain valid token and sessionId.")

        sess_id_str = str(raw_sess_id).strip()
        if not _SESSION_ID_RE.match(sess_id_str):
            raise RuntimeError("Login response contained an invalid sessionId format.")
        if not _SESSION_TOKEN_RE.match(token):
            raise RuntimeError("Login response contained an invalid session token format.")

        self.session_token = token
        self.session_id = sess_id_str
        self.password = ""
        self.session.headers["Authorization"] = f"Session {token}"
        self._log(f"Session created (sessionId={sess_id_str}, {dur:.2f}s).")

    def logout(self) -> None:
        """Delete the active Hitachi REST session cleanly."""
        try:
            if not self.session_token or self.session_id is None or not self.storage_device_id:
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
                    enforce_deadline=False,
                )
            self._log(f"Session closed ({time.monotonic() - t0:.2f}s).")
        except Exception as exc:  # noqa: BLE001
            self._log(f"Logout warning: {_sanitize_log_text(str(exc))}")
        finally:
            self.password = ""
            self.session_token = None
            self.session_id = None
            self.session.headers.pop("Authorization", None)
            self.session.close()

    def get(
        self,
        rel_path: str,
        *,
        params: dict[str, Any] | None = None,
        optional: bool = False,
    ) -> dict[str, Any] | None:
        """Perform an authenticated GET against /ConfigurationManager/v1/objects/storages/{id}/{rel_path}."""
        if not self.storage_device_id:
            raise RuntimeError("storageDeviceId not initialized.")
        rem = self.remaining_budget()
        if rem < 1.5:
            self.budget_exhausted = True
            self._log(f"Runtime budget reached; skipping GET {rel_path}")
            return None

        clean_rel = rel_path.lstrip("/")
        if clean_rel:
            url = f"{self.api_root}/objects/storages/{self.storage_device_id}/{clean_rel}"
        else:
            url = f"{self.api_root}/objects/storages/{self.storage_device_id}"

        req_timeout = (min(float(self.timeout), 10.0, rem), min(float(self.timeout), rem))
        t0 = time.monotonic()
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
                raw_body = self._read_limited(resp, MAX_RESPONSE_BYTES, f"GET {clean_rel or 'storage'}")
        except requests.Timeout:
            self._log(f"Timeout on GET {clean_rel or 'storage'} after {time.monotonic() - t0:.2f}s")
            if optional:
                return None
            raise
        except requests.RequestException as exc:
            self._log(f"Request error on GET {clean_rel or 'storage'}: {_sanitize_log_text(str(exc))}")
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
                f"{_sanitize_log_text(raw_body.decode('utf-8', errors='replace'), 120)}"
            )
            return None
        if status_code != 200:
            err_msg = _sanitize_log_text(raw_body.decode("utf-8", errors="replace"))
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
        for sub_key in ("chbs", "dkbs", "lanbs"):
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
    return _pick_keys(item, _BOX_KEYS)


def _normalize_components(raw_payload: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Normalize and project Hitachi /components/instance payloads (flat or nested under data/cbxs/dkus)."""
    root: dict[str, Any] = raw_payload
    if isinstance(raw_payload.get("data"), dict):
        root = raw_payload["data"]

    categories = ("ctls", "psus", "fans", "bkmfs", "dkus", "cbxs", "encs")
    raw_lists: dict[str, list[dict[str, Any]]] = {
        cat: _ensure_list(root.get(cat))[:MAX_COMPONENTS_PER_CATEGORY] for cat in categories
    }

    # Flatten nested psus / fans / bkmfs if a firmware nests them inside cbxs, dkus, or ctls
    seen_locs: dict[str, set[str]] = {
        cat: {str(x.get("location") or x.get("id") or "") for x in raw_lists[cat]}
        for cat in ("psus", "fans", "bkmfs")
    }
    for container_key in ("cbxs", "dkus", "ctls"):
        for parent in raw_lists.get(container_key, []):
            parent_loc = str(parent.get("location") or "")
            for sub_key in ("psus", "fans", "bkmfs"):
                for sub_item in _ensure_list(parent.get(sub_key)):
                    if len(raw_lists[sub_key]) >= MAX_COMPONENTS_PER_CATEGORY:
                        break
                    loc = str(sub_item.get("location") or sub_item.get("id") or "")
                    if loc and loc in seen_locs[sub_key]:
                        continue
                    enriched = dict(sub_item)
                    if parent_loc and "parentLocation" not in enriched:
                        enriched["parentLocation"] = parent_loc
                    raw_lists[sub_key].append(enriched)
                    if loc:
                        seen_locs[sub_key].add(loc)

    return {
        cat: [_project_component(cat, item) for item in items]
        for cat, items in raw_lists.items()
    }


def _fetch_alerts(
    client: HitachiVSPRESTClient,
    alert_types: Sequence[str],
) -> dict[str, Any]:
    """Query SIM alerts across configured Hitachi alert types (CTL1, CTL2, DKC, DKU) with pagination & deduplication."""
    all_alerts: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str, str]] = set()
    queried_types: list[str] = []
    skipped_types: list[str] = []
    truncated = False
    page_size = 100

    for atype in alert_types:
        if client.budget_exhausted:
            break
        start = 1
        fetched_for_type = 0
        type_succeeded = False

        while fetched_for_type < MAX_ALERTS_PER_TYPE and not client.budget_exhausted:
            count = min(page_size, MAX_ALERTS_PER_TYPE - fetched_for_type)
            resp = client.get(
                "alerts",
                params={"type": atype, "start": start, "count": count},
                optional=True,
            )
            if resp is None:
                break
            type_succeeded = True
            entries = _ensure_list(resp.get("data"))
            if not entries:
                break
            for entry in entries:
                trimmed = _pick_keys(entry, _ALERT_KEYS)
                if not trimmed.get("location"):
                    trimmed["location"] = atype
                trimmed["alertSourceType"] = atype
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
        else:
            skipped_types.append(atype)

    return {
        "queried_types": queried_types,
        "skipped_types": skipped_types,
        "truncated": truncated,
        "alerts": all_alerts,
    }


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


def _is_allowed_password_store_path(pw_file: str) -> bool:
    """Restrict password store file reads strictly to regular files inside $OMD_ROOT/var/check_mk."""
    omd_root = os.environ.get("OMD_ROOT")
    if not omd_root:
        return False
    allowed_dir = os.path.realpath(os.path.join(omd_root, "var", "check_mk"))
    resolved_file = os.path.realpath(pw_file)
    try:
        if os.path.commonpath([allowed_dir, resolved_file]) != allowed_dir:
            return False
        st = os.stat(resolved_file)
        return stat.S_ISREG(st.st_mode)
    except (ValueError, OSError):
        return False


def _resolve_password(password: str | None, password_id: str | None) -> str:
    """Resolve password securely from Checkmk Password Store (--password-id) or CLI (--password)."""
    if password is not None:
        return password
    if not password_id:
        raise RuntimeError("Either --password-id or --password must be provided.")

    # Validate file path jail up front whenever the "<id>:<path>" format is supplied
    if ":" in password_id:
        pw_id, pw_file = password_id.split(":", 1)
        if not pw_id or not _is_allowed_password_store_path(pw_file):
            raise RuntimeError("Rejected password store reference outside Checkmk site var/check_mk.")
    else:
        pw_id, pw_file = "", ""

    # 1. Checkmk 2.5+ password store API
    try:
        from cmk.password_store.v1_unstable import dereference_secret  # type: ignore[import-not-found]

        secret = dereference_secret(password_id)
        return secret.reveal() if hasattr(secret, "reveal") else str(secret)
    except Exception:  # noqa: BLE001
        pass

    # 2. Checkmk 2.3 / 2.4 password store helper (path already jailed above)
    if pw_id and pw_file:
        try:
            from pathlib import Path
            from cmk.utils import password_store  # type: ignore[import-not-found]

            if hasattr(password_store, "load"):
                store = password_store.load(Path(pw_file))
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
        try:
            with open(pw_file, encoding="utf-8") as fh:
                for line in fh:
                    if ":" in line:
                        key, val = line.rstrip("\r\n").split(":", 1)
                        if key == pw_id:
                            return val
        except OSError:
            pass

    raise RuntimeError("Failed to resolve password from Checkmk password store reference.")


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
        "--storage-device-id",
        default="",
        help="Optional explicit storageDeviceId (e.g. 882000123456); auto-discovered if omitted",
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
        help="Comma-separated list of sections to fetch (system,components,drives,alerts)",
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

    for target_host, is_failover in candidates:
        client = HitachiVSPRESTClient(
            host=target_host,
            username=username,
            password=password,
            protocol=protocol,
            port=port,
            verify_ssl=verify_ssl,
            tls_min_version=tls_min_version,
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
                primary_error = _sanitize_log_text(str(exc), 200)
                if len(candidates) > 1 and debug:
                    sys.stderr.write(
                        f"[hitachi_vsp_rest] Primary controller '{primary_host}' failed "
                        f"({primary_error}); failing over to secondary '{secondary_host}'...\n"
                    )

    raise RuntimeError(
        "Failed to connect to Hitachi VSP REST API"
        + (f" (primary: {primary_error}; secondary: {_sanitize_log_text(str(last_error), 200)})" if secondary_host else f": {last_error}")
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

        enabled_sections = {
            s.strip().lower() for s in args.sections.split(",") if s.strip()
        }
        if not enabled_sections:
            enabled_sections = set(DEFAULT_SECTIONS)

        password = _resolve_password(args.password, args.password_id)
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"Configuration error: {_sanitize_log_text(str(exc))}\n")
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

    def _set_active_client(c: HitachiVSPRESTClient | None) -> None:
        active_client_ref[0] = c

    def _handle_signal(signum: int, _frame: Any) -> None:
        if active_client_ref[0] is not None:
            active_client_ref[0].logout()
        slot.release()
        sys.exit(128 + signum)

    prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)
    prev_sigint = signal.signal(signal.SIGINT, _handle_signal)

    try:
        slot.acquire()
        client, storage_summary, failover_active, primary_error = _connect_with_failover(
            primary_host=primary_host,
            secondary_host=secondary_host,
            username=args.username,
            password=password,
            protocol=args.protocol,
            port=args.port,
            verify_ssl=not args.no_cert_check,
            tls_min_version=args.tls_min_version,
            timeout=args.timeout,
            max_runtime=args.max_runtime,
            deadline=deadline,
            explicit_storage_id=explicit_storage_id,
            debug=args.debug,
            on_client_created=_set_active_client,
        )
        password = ""

        # 1. Storage System info
        if "system" in enabled_sections:
            detail_resp = client.get("", optional=True)
            system_info = dict(storage_summary)
            if isinstance(detail_resp, dict):
                system_info.update(_pick_keys(detail_resp, _STORAGE_KEYS))
            system_info["storageDeviceId"] = client.storage_device_id
            system_info["connectedHost"] = client.host
            system_info["primaryHost"] = primary_host
            system_info["secondaryHost"] = secondary_host or ""
            system_info["failoverActive"] = failover_active
            if primary_error:
                system_info["primaryError"] = primary_error
            _emit_section("system", system_info)

        # 2. Hardware Components (Controllers, PSUs, Fans, BKMFs/Batteries, DKUs/CBXs)
        if "components" in enabled_sections and not client.budget_exhausted:
            comp_resp = client.get(
                "components/instance",
                params={"componentOption": "class"},
                optional=True,
            )
            if comp_resp is None and not client.budget_exhausted:
                comp_resp = client.get("components/instance", optional=True)
            if comp_resp is not None:
                _emit_section("components", _normalize_components(comp_resp))

        # 3. Physical Drives
        if "drives" in enabled_sections and not client.budget_exhausted:
            drives_resp = client.get("drives", optional=True)
            if drives_resp is not None:
                drives_list = [
                    _pick_keys(d, _DRIVE_KEYS)
                    for d in _ensure_list(drives_resp.get("data"))[:MAX_DRIVES]
                ]
                _emit_section("drives", drives_list)

        # 4. SIM Alerts
        if "alerts" in enabled_sections and not client.budget_exhausted:
            alerts_payload = _fetch_alerts(client, alert_types)
            _emit_section("alerts", alerts_payload)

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
        sys.stderr.write(f"Hitachi VSP REST agent error: {_sanitize_log_text(str(exc))}\n")
        return 1
    finally:
        password = ""
        if active_client_ref[0] is not None:
            active_client_ref[0].logout()
            active_client_ref[0] = None
        slot.release()
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)


if __name__ == "__main__":
    sys.exit(main())
