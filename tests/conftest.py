"""Pytest configuration and Checkmk cmk.agent_based.v2 compatibility shim.

When running inside a Checkmk environment, the real `cmk.agent_based.v2` API is used.
When running standalone (e.g. local dev or GitHub Actions), a faithful lightweight
compatibility layer is registered so all check, discovery, and inventory plugins can
be imported and unit-tested without requiring a full Checkmk installation.
"""

from __future__ import annotations

import dataclasses
import enum
import pathlib
import ssl
import subprocess
import sys
import threading
import types
from collections.abc import Callable, Iterable, Mapping
from http.server import ThreadingHTTPServer
from typing import Any

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGIN_ROOT = REPO_ROOT / "plugin"
SIMULATOR_ROOT = REPO_ROOT / "simulator"


def _ensure_plugin_namespace() -> None:
    """Expose `plugin/hitachi_vsp_rest` under `cmk_addons.plugins.hitachi_vsp_rest`."""
    if str(SIMULATOR_ROOT) not in sys.path:
        sys.path.insert(0, str(SIMULATOR_ROOT))

    if "cmk_addons" not in sys.modules:
        cmk_addons = types.ModuleType("cmk_addons")
        cmk_addons.__path__ = []
        sys.modules["cmk_addons"] = cmk_addons

    if "cmk_addons.plugins" not in sys.modules:
        cmk_plugins = types.ModuleType("cmk_addons.plugins")
        cmk_plugins.__path__ = [str(PLUGIN_ROOT)]
        sys.modules["cmk_addons.plugins"] = cmk_plugins
        sys.modules["cmk_addons"].plugins = cmk_plugins  # type: ignore[attr-defined]


def _install_cmk_v2_shim_if_needed() -> None:
    """Install a lightweight cmk.agent_based.v2 shim only if Checkmk is not installed."""
    try:
        import cmk.agent_based.v2  # noqa: F401
        return
    except ImportError:
        pass

    cmk_mod = types.ModuleType("cmk")
    cmk_mod.__path__ = []
    ab_mod = types.ModuleType("cmk.agent_based")
    ab_mod.__path__ = []
    v2 = types.ModuleType("cmk.agent_based.v2")

    class State(enum.IntEnum):
        OK = 0
        WARN = 1
        CRIT = 2
        UNKNOWN = 3

        @classmethod
        def worst(cls, *states: State) -> State:
            order = {cls.OK: 0, cls.WARN: 1, cls.UNKNOWN: 2, cls.CRIT: 3}
            return max(states, key=lambda s: order[s]) if states else cls.OK

    @dataclasses.dataclass(frozen=True)
    class Service:
        item: str | None = None
        parameters: Mapping[str, Any] | None = None
        labels: list[Any] | None = None

    @dataclasses.dataclass(frozen=True)
    class Result:
        state: State
        summary: str = ""
        notice: str = ""
        details: str = ""

        def __post_init__(self) -> None:
            if not self.summary and not self.notice:
                raise ValueError("Result requires either summary or notice")
            if not self.details:
                object.__setattr__(self, "details", self.summary or self.notice)

    @dataclasses.dataclass(frozen=True)
    class Metric:
        name: str
        value: float
        levels: tuple[float | None, float | None] | None = None
        boundaries: tuple[float | None, float | None] | None = None

    @dataclasses.dataclass(frozen=True)
    class Attributes:
        path: list[str]
        inventory_attributes: Mapping[str, Any] = dataclasses.field(default_factory=dict)
        status_attributes: Mapping[str, Any] = dataclasses.field(default_factory=dict)

    @dataclasses.dataclass(frozen=True)
    class TableRow:
        path: list[str]
        key_columns: Mapping[str, Any]
        inventory_columns: Mapping[str, Any] = dataclasses.field(default_factory=dict)
        status_columns: Mapping[str, Any] = dataclasses.field(default_factory=dict)

    @dataclasses.dataclass
    class AgentSection:
        name: str
        parse_function: Callable[..., Any]

    @dataclasses.dataclass
    class CheckPlugin:
        name: str
        service_name: str
        discovery_function: Callable[..., Any]
        check_function: Callable[..., Any]
        discovery_ruleset_name: str | None = None
        discovery_default_parameters: Mapping[str, Any] | None = None
        check_ruleset_name: str | None = None
        check_default_parameters: Mapping[str, Any] | None = None
        sections: list[str] | None = None

    @dataclasses.dataclass
    class InventoryPlugin:
        name: str
        inventory_function: Callable[..., Any]
        sections: list[str] | None = None

    class GetRateError(Exception):
        pass

    _VALUE_STORE: dict[str, Any] = {}

    def get_value_store() -> dict[str, Any]:
        return _VALUE_STORE

    def get_rate(
        value_store: dict[str, Any],
        key: str,
        time: float,
        value: float,
        *,
        raise_overflow: bool = False,
    ) -> float:
        prev = value_store.get(key)
        value_store[key] = (time, value)
        if prev is None:
            raise GetRateError("Initialized counter")
        prev_time, prev_val = prev
        dt = time - prev_time
        if dt <= 0:
            raise GetRateError("Non-positive time delta")
        dv = value - prev_val
        if dv < 0 and raise_overflow:
            raise GetRateError("Counter wrapped")
        return dv / dt

    def _extract_fixed(levels: Any) -> tuple[float, float] | None:
        if levels is None:
            return None
        if isinstance(levels, tuple) and len(levels) == 2 and levels[0] == "fixed":
            return (float(levels[1][0]), float(levels[1][1]))
        return None

    def check_levels(
        value: float,
        *,
        levels_upper: Any = None,
        levels_lower: Any = None,
        metric_name: str | None = None,
        render_func: Callable[[float], str] = str,
        label: str | None = None,
        boundaries: tuple[float | None, float | None] | None = None,
        notice_only: bool = False,
    ) -> Iterable[Result | Metric]:
        state = State.OK
        upper = _extract_fixed(levels_upper)
        lower = _extract_fixed(levels_lower)
        lvl_txt = ""

        if upper is not None:
            warn_u, crit_u = upper
            if value >= crit_u:
                state = State.CRIT
                lvl_txt = f" (warn/crit at {render_func(warn_u)}/{render_func(crit_u)})"
            elif value >= warn_u:
                state = State.WARN
                lvl_txt = f" (warn/crit at {render_func(warn_u)}/{render_func(crit_u)})"

        if lower is not None and state != State.CRIT:
            warn_l, crit_l = lower
            if value <= crit_l:
                state = State.CRIT
                lvl_txt = f" (warn/crit below {render_func(warn_l)}/{render_func(crit_l)})"
            elif value <= warn_l and state == State.OK:
                state = State.WARN
                lvl_txt = f" (warn/crit below {render_func(warn_l)}/{render_func(crit_l)})"

        text = f"{label}: {render_func(value)}{lvl_txt}" if label else f"{render_func(value)}{lvl_txt}"
        if notice_only and state == State.OK:
            yield Result(state=state, notice=text)
        else:
            yield Result(state=state, summary=text)

        if metric_name:
            yield Metric(metric_name, float(value), levels=upper, boundaries=boundaries)

    render_ns = types.SimpleNamespace(
        percent=lambda v: f"{v:.2f}%",
        timespan=lambda s: f"{int(s)} s",
        iobandwidth=lambda b: f"{b / 1_000_000:.2f} MB/s",
    )

    v2.AgentSection = AgentSection
    v2.Attributes = Attributes
    v2.CheckPlugin = CheckPlugin
    v2.CheckResult = Iterable[Result | Metric]
    v2.DiscoveryResult = Iterable[Service]
    v2.GetRateError = GetRateError
    v2.InventoryPlugin = InventoryPlugin
    v2.InventoryResult = Iterable[Attributes | TableRow]
    v2.Metric = Metric
    v2.Result = Result
    v2.Service = Service
    v2.State = State
    v2.StringTable = list[list[str]]
    v2.TableRow = TableRow
    v2.check_levels = check_levels
    v2.get_rate = get_rate
    v2.get_value_store = get_value_store
    v2.render = render_ns

    sys.modules["cmk"] = cmk_mod
    sys.modules["cmk.agent_based"] = ab_mod
    sys.modules["cmk.agent_based.v2"] = v2
    cmk_mod.agent_based = ab_mod  # type: ignore[attr-defined]
    ab_mod.v2 = v2  # type: ignore[attr-defined]


_install_cmk_v2_shim_if_needed()
_ensure_plugin_namespace()


@pytest.fixture(autouse=True)
def _reset_value_store() -> None:
    """Ensure clean rate value store before every test."""
    from cmk.agent_based.v2 import get_value_store

    try:
        store = get_value_store()
        store.clear()
    except Exception:
        pass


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
    import app as sim_app
    from profiles import StorageProfile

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
