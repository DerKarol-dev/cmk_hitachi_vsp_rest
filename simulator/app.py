"""Hitachi VSP GUM Platform REST-API HTTPS Simulator."""

from __future__ import annotations

import base64
import json
import os
import pathlib
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from profiles import StorageProfile

SIM_PROFILE = os.environ.get("SIM_PROFILE", "vsp_g700")
SIM_USER = os.environ.get("SIM_USER", "monitoring")
SIM_PASSWORD = os.environ.get("SIM_PASSWORD", "hitachi123")
SIM_PORT = int(os.environ.get("SIM_PORT", "8443"))
SIM_CERT = os.environ.get("SIM_CERT", "/certs/server.crt")
SIM_KEY = os.environ.get("SIM_KEY", "/certs/server.key")
MAX_SESSIONS = int(os.environ.get("SIM_MAX_SESSIONS", "10"))
SESSION_TTL_SEC = int(os.environ.get("SIM_SESSION_TTL", "900"))

profile = StorageProfile(SIM_PROFILE)
sessions_lock = threading.Lock()
active_sessions: dict[str, dict[str, Any]] = {}
_next_session_id = 1


def _prune_sessions() -> None:
    now = time.time()
    expired = [tok for tok, info in active_sessions.items() if now - info["ts"] > SESSION_TTL_SEC]
    for tok in expired:
        active_sessions.pop(tok, None)


def _check_basic_auth(auth_header: str) -> bool:
    if not auth_header.startswith("Basic "):
        return False
    try:
        decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
        user, password = decoded.split(":", 1)
    except Exception:
        return False
    return user == SIM_USER and password == SIM_PASSWORD


def _check_session_auth(auth_header: str) -> str | None:
    if not auth_header.startswith("Session "):
        return None
    token = auth_header[len("Session ") :].strip()
    with sessions_lock:
        _prune_sessions()
        if token in active_sessions:
            active_sessions[token]["ts"] = time.time()
            return token
    return None


def _hitachi_error(error_source: str, message: str, cause: str = "") -> dict[str, Any]:
    return {
        "errorSource": error_source,
        "messageID": "KART00001-E",
        "message": message,
        "cause": cause,
        "solution": "",
    }


class HitachiVSPRESTHandler(BaseHTTPRequestHandler):
    server_version = "Hitachi-VSP-REST-Simulator/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        print(f"[{SIM_PROFILE}] {self.address_string()} - {fmt % args}", file=sys.stderr, flush=True)

    def _send_json(self, status: int, payload: dict[str, Any] | None) -> None:
        body = b"" if payload is None else json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)

        if path == "/_sim/status":
            with sessions_lock:
                _prune_sessions()
                sess_count = len(active_sessions)
            self._send_json(
                200,
                {
                    "profile": profile.profile_name,
                    "model": profile.meta["model"],
                    "storageDeviceId": profile.storage_device_id,
                    "scenario": profile.scenario,
                    "active_sessions": sess_count,
                },
            )
            return

        if path == "/ConfigurationManager/v1/objects/storages":
            if profile.meta.get("simple_only"):
                self._send_json(404, _hitachi_error(path, "Use /ConfigurationManager/simple/v1 on this VSP One model."))
                return
            self._send_json(200, profile.get_storages())
            return

        # VSP One Block Simple REST API (/ConfigurationManager/simple/v1/objects/...)
        simple_prefix = "/ConfigurationManager/simple/v1/objects"
        if path.startswith(simple_prefix + "/"):
            token = _check_session_auth(self.headers.get("Authorization", ""))
            if not token:
                self._send_json(401, _hitachi_error(path, "Invalid or expired Session token."))
                return
            s_rel = path[len(simple_prefix) :].lstrip("/")
            if s_rel in ("storage", "storages"):
                self._send_json(200, profile.get_storage_detail())
            elif s_rel == "health-status":
                self._send_json(200, profile.get_health_status())
            elif s_rel == "drives":
                self._send_json(200, profile.get_simple_drives())
            elif s_rel == "alerts":
                self._send_json(200, profile.get_alerts("DKC"))
            elif s_rel == "ports":
                include_logins = "logins" in (query.get("detailInfoType", [""])[0] or "")
                self._send_json(200, profile.get_ports(include_logins=include_logins or True))
            elif s_rel == "host-groups":
                self._send_json(200, profile.get_host_groups())
            else:
                self._send_json(404, _hitachi_error(path, f"Unsupported simple/v1 endpoint: {s_rel}"))
            return

        prefix = f"/ConfigurationManager/v1/objects/storages/{profile.storage_device_id}"
        if not path.startswith("/ConfigurationManager/v1/objects/storages/"):
            self._send_json(404, _hitachi_error(path, "Resource not found."))
            return

        if path != prefix and not path.startswith(prefix + "/"):
            self._send_json(404, _hitachi_error(path, "Unknown storageDeviceId."))
            return

        token = _check_session_auth(self.headers.get("Authorization", ""))
        if not token:
            self._send_json(401, _hitachi_error(path, "Invalid or expired Session token."))
            return

        rel = path[len(prefix) :].lstrip("/")
        if rel == "":
            self._send_json(200, profile.get_storage_detail())
        elif rel == "components/instance":
            if (
                profile.meta.get("g350_real_schema")
                or profile.meta.get("e_series_real_schema")
                or profile.meta.get("vsp_one_dkcs_schema")
            ) and query.get("componentOption"):
                self._send_json(404, _hitachi_error(path, "The API is not supported for the specified storage system."))
                return
            self._send_json(200, profile.get_components())
        elif rel == "drives":
            self._send_json(200, profile.get_drives())
        elif rel == "alerts":
            alert_type = (query.get("type", ["DKC"])[0] or "DKC").upper()
            self._send_json(200, profile.get_alerts(alert_type))
        elif rel == "ports":
            include_logins = "logins" in (query.get("detailInfoType", [""])[0] or "")
            self._send_json(200, profile.get_ports(include_logins=include_logins))
        elif rel == "host-groups":
            self._send_json(200, profile.get_host_groups())
        else:
            self._send_json(404, _hitachi_error(path, f"Unsupported endpoint: {rel}"))

    def do_POST(self) -> None:  # noqa: N802
        global _next_session_id
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path == "/_sim/scenario":
            body = self._read_json_body()
            scenario = str(body.get("scenario", "")).strip()
            try:
                profile.set_scenario(scenario)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, {"profile": profile.profile_name, "scenario": profile.scenario})
            return

        sessions_path = f"/ConfigurationManager/v1/objects/storages/{profile.storage_device_id}/sessions"
        simple_sessions_path = "/ConfigurationManager/simple/v1/objects/sessions"
        if path not in (sessions_path, simple_sessions_path):
            self._send_json(404, _hitachi_error(path, "Unsupported POST endpoint."))
            return

        if not _check_basic_auth(self.headers.get("Authorization", "")):
            self._send_json(401, _hitachi_error(path, "Authentication failed."))
            return

        with sessions_lock:
            _prune_sessions()
            if len(active_sessions) >= MAX_SESSIONS:
                self._send_json(503, _hitachi_error(path, "Maximum concurrent REST sessions reached."))
                return
            sess_id = _next_session_id
            _next_session_id += 1
            token = secrets.token_hex(24)
            active_sessions[token] = {"sessionId": sess_id, "ts": time.time()}

        self._send_json(200, {"token": token, "sessionId": sess_id})

    def do_DELETE(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        sessions_prefix = f"/ConfigurationManager/v1/objects/storages/{profile.storage_device_id}/sessions/"
        simple_sessions_prefix = "/ConfigurationManager/simple/v1/objects/sessions/"

        if path.startswith(sessions_prefix):
            sess_id_str = path[len(sessions_prefix) :]
        elif path.startswith(simple_sessions_prefix):
            sess_id_str = path[len(simple_sessions_prefix) :]
        else:
            self._send_json(404, _hitachi_error(path, "Unsupported DELETE endpoint."))
            return

        token = _check_session_auth(self.headers.get("Authorization", ""))
        if not token:
            self._send_json(401, _hitachi_error(path, "Invalid or expired Session token."))
            return

        with sessions_lock:
            info = active_sessions.get(token)
            if info and str(info["sessionId"]) == sess_id_str:
                active_sessions.pop(token, None)
                self._send_json(200, {"sessionId": info["sessionId"], "status": "deleted"})
                return

        self._send_json(404, _hitachi_error(path, "Session not found."))


def _ensure_certs(cert_path: str, key_path: str) -> tuple[str, str]:
    if pathlib.Path(cert_path).is_file() and pathlib.Path(key_path).is_file():
        return cert_path, key_path
    tmp_dir = pathlib.Path(tempfile.mkdtemp(prefix="hitachi_sim_certs_"))
    gen_cert = tmp_dir / "server.crt"
    gen_key = tmp_dir / "server.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(gen_key),
            "-out",
            str(gen_cert),
            "-days",
            "365",
            "-subj",
            "/CN=hitachi-vsp-sim",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return str(gen_cert), str(gen_key)


def main() -> None:
    cert_file, key_file = _ensure_certs(SIM_CERT, SIM_KEY)
    httpd = ThreadingHTTPServer(("0.0.0.0", SIM_PORT), HitachiVSPRESTHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print(
        f"Starting Hitachi VSP Simulator ({SIM_PROFILE}, {profile.meta['model']}) on https://0.0.0.0:{SIM_PORT}",
        flush=True,
    )
    httpd.serve_forever()


if __name__ == "__main__":
    main()
