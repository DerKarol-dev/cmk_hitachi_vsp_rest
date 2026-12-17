# Copyright (C) 2026 DerKarol
# SPDX-License-Identifier: GPL-2.0-or-later
"""Server-side call definition for the Hitachi VSP REST API special agent."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Literal

from pydantic import BaseModel

from cmk.server_side_calls.v1 import (
    HostConfig,
    Secret,
    SpecialAgentCommand,
    SpecialAgentConfig,
)


class HitachiVSPParams(BaseModel):
    username: str
    password: Secret
    protocol: Literal["https", "http"] = "https"
    port: int = 443
    verify_ssl: bool = True
    tls_min_version: Literal["tls12", "tls13", "legacy"] = "tls12"
    api_mode: Literal["auto", "classic", "vsp_one_simple"] = "auto"
    address_source: Literal["hostname", "ip"] = "hostname"
    dns_domain: str | None = None
    custom_host: str | None = None
    secondary_host: str | None = None
    auto_failover: bool = False
    storage_device_id: str | None = None
    timeout: int = 15
    max_runtime: int = 50
    max_sessions: int = 2
    alert_types: Sequence[str] | None = None
    sections: Sequence[str] | None = None
    fetch_port_logins: bool = False
    check_mgmt_reachability: bool = False
    mgmt_reachability_port: int = 443
    mgmt_reachability_timeout: int = 3
    mgmt_reachability_targets: Sequence[str] | None = None


def _resolve_target_host(params: HitachiVSPParams, host_config: HostConfig) -> str:
    if params.custom_host and params.custom_host.strip():
        return params.custom_host.strip()
    if params.address_source == "ip":
        try:
            return host_config.primary_ip_config.address
        except ValueError:
            return host_config.name
    target = host_config.name.strip()
    if params.dns_domain and "." not in target and ":" not in target:
        suffix = params.dns_domain.strip().lstrip(".")
        if suffix:
            return f"{target}.{suffix}"
    return target


def _generate_special_agent_commands(
    params: HitachiVSPParams,
    host_config: HostConfig,
) -> Iterator[SpecialAgentCommand]:
    args: list[str | Secret] = [
        f"--username={params.username}",
        "--password-id",
        params.password,
        f"--protocol={params.protocol}",
        f"--port={params.port}",
        f"--tls-min-version={params.tls_min_version}",
        f"--api-mode={params.api_mode}",
        f"--timeout={params.timeout}",
        f"--max-runtime={params.max_runtime}",
        f"--max-sessions={params.max_sessions}",
    ]

    if not params.verify_ssl:
        args.append("--no-cert-check")

    if params.secondary_host and params.secondary_host.strip():
        args.append(f"--secondary-host={params.secondary_host.strip()}")

    if params.auto_failover:
        args.append("--auto-failover")

    if params.storage_device_id and params.storage_device_id.strip():
        args.append(f"--storage-device-id={params.storage_device_id.strip()}")

    if params.alert_types:
        args.append(f"--alert-types={','.join(params.alert_types)}")

    if params.sections:
        args.append(f"--sections={','.join(params.sections)}")

    if params.fetch_port_logins:
        args.append("--fetch-port-logins")

    if params.check_mgmt_reachability:
        args.extend(
            [
                "--check-mgmt-reachability",
                f"--mgmt-reachability-port={params.mgmt_reachability_port}",
                f"--mgmt-reachability-timeout={params.mgmt_reachability_timeout}",
            ]
        )
        if params.mgmt_reachability_targets:
            args.append(f"--mgmt-reachability-targets={','.join(params.mgmt_reachability_targets)}")

    args.extend(["--", _resolve_target_host(params, host_config)])

    yield SpecialAgentCommand(command_arguments=args)


special_agent_hitachi_vsp_rest = SpecialAgentConfig(
    name="hitachi_vsp_rest",
    parameter_parser=HitachiVSPParams.model_validate,
    commands_function=_generate_special_agent_commands,
)
