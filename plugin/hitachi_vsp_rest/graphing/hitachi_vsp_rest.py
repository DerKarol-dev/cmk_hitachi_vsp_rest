# Copyright (C) 2026 DerKarol
# SPDX-License-Identifier: GPL-2.0-or-later
"""Metrics and graphs for Hitachi VSP REST API power, battery life, reachability, and port login checks."""

from __future__ import annotations

from cmk.graphing.v1 import Title
from cmk.graphing.v1.graphs import Graph, MinimalRange
from cmk.graphing.v1.metrics import (
    AutoPrecision,
    Color,
    DecimalNotation,
    Metric,
    SINotation,
    StrictPrecision,
    Unit,
)

UNIT_SECONDS = Unit(SINotation("s"), AutoPrecision(2))
UNIT_COUNT = Unit(DecimalNotation(""), StrictPrecision(0))
UNIT_WATT = Unit(SINotation("W"), AutoPrecision(1))
UNIT_PERCENT = Unit(DecimalNotation("%"), StrictPrecision(0))

metric_hitachi_vsp_rest_battery_life = Metric(
    name="hitachi_vsp_rest_battery_life",
    title=Title("Cache backup battery life"),
    unit=UNIT_PERCENT,
    color=Color.GREEN,
)

graph_hitachi_vsp_rest_battery_life = Graph(
    name="hitachi_vsp_rest_battery_life",
    title=Title("Hitachi VSP Cache Backup Battery Life"),
    minimal_range=MinimalRange(0, 100),
    simple_lines=["hitachi_vsp_rest_battery_life"],
)

metric_hitachi_vsp_rest_power_consumption = Metric(
    name="hitachi_vsp_rest_power_consumption",
    title=Title("Storage system power consumption"),
    unit=UNIT_WATT,
    color=Color.ORANGE,
)

graph_hitachi_vsp_rest_power_consumption = Graph(
    name="hitachi_vsp_rest_power_consumption",
    title=Title("Hitachi VSP System Power Consumption"),
    minimal_range=MinimalRange(0, 500),
    simple_lines=["hitachi_vsp_rest_power_consumption"],
)

metric_hitachi_vsp_rest_mgmt_tcp_latency = Metric(
    name="hitachi_vsp_rest_mgmt_tcp_latency",
    title=Title("Management TCP connect latency"),
    unit=UNIT_SECONDS,
    color=Color.BLUE,
)

graph_hitachi_vsp_rest_mgmt_tcp_latency = Graph(
    name="hitachi_vsp_rest_mgmt_tcp_latency",
    title=Title("Hitachi VSP Management TCP Reachability Latency"),
    minimal_range=MinimalRange(0, 0.05),
    simple_lines=["hitachi_vsp_rest_mgmt_tcp_latency"],
)

metric_hitachi_vsp_rest_port_logins = Metric(
    name="hitachi_vsp_rest_port_logins",
    title=Title("Logged-in host initiators"),
    unit=UNIT_COUNT,
    color=Color.GREEN,
)

graph_hitachi_vsp_rest_port_logins = Graph(
    name="hitachi_vsp_rest_port_logins",
    title=Title("Hitachi VSP Storage Port Active Host Logins"),
    minimal_range=MinimalRange(0, 4),
    simple_lines=["hitachi_vsp_rest_port_logins"],
)
