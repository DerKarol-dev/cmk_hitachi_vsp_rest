# Copyright (C) 2026 DerKarol
# SPDX-License-Identifier: GPL-2.0-or-later
"""HW/SW Inventory plugin for Hitachi VSP REST API (System, Controllers, Drive Boxes, Drives)."""

from typing import Any

from cmk.agent_based.v2 import (
    Attributes,
    InventoryPlugin,
    InventoryResult,
    TableRow,
)

from cmk_addons.plugins.hitachi_vsp_rest.agent_based.common import (
    ensure_dict_list,
    extract_login_identifier,
    is_not_installed,
    safe_bool,
    sanitize_text,
)


def _opt_str(value: Any, max_len: int = 80, *, strip_dash: bool = False) -> str | None:
    cleaned = sanitize_text(value, "", max_len)
    if not cleaned or (strip_dash and cleaned == "-"):
        return None
    return cleaned


def inventory_hitachi_vsp_rest(
    section_hitachi_vsp_rest_system: dict[str, Any] | None,
    section_hitachi_vsp_rest_components: dict[str, dict[str, dict[str, Any]]] | None,
    section_hitachi_vsp_rest_drives: dict[str, dict[str, Any]] | None,
    section_hitachi_vsp_rest_ports: dict[str, dict[str, Any]] | None,
) -> InventoryResult:
    if section_hitachi_vsp_rest_system:
        sys_info = section_hitachi_vsp_rest_system
        yield Attributes(
            path=["hardware", "system"],
            inventory_attributes={
                "manufacturer": "Hitachi Vantara",
                "product": _opt_str(sys_info.get("model"), 80),
                "serial": _opt_str(sys_info.get("serialNumber"), 64),
                "model": _opt_str(sys_info.get("storageDeviceId"), 64),
            },
        )
        yield Attributes(
            path=["software", "os"],
            inventory_attributes={
                "name": "Hitachi SVOS RF",
                "version": _opt_str(sys_info.get("dkcMicroVersion"), 64),
            },
        )

    if section_hitachi_vsp_rest_components:
        for loc, ctl in section_hitachi_vsp_rest_components.get("ctls", {}).items():
            if is_not_installed(ctl.get("status")):
                continue
            yield TableRow(
                path=["hardware", "components", "modules"],
                key_columns={"index": loc},
                inventory_columns={
                    "name": loc,
                    "type": sanitize_text(ctl.get("type"), "Controller Board", 80),
                    "model": _opt_str(ctl.get("partNumber"), 64),
                    "serial": _opt_str(ctl.get("serialNumber"), 64),
                },
                status_columns={
                    "state": _opt_str(ctl.get("status"), 64),
                },
            )

        for loc, box in section_hitachi_vsp_rest_components.get("boxes", {}).items():
            if is_not_installed(box.get("status")):
                continue
            yield TableRow(
                path=["hardware", "components", "chassis"],
                key_columns={"index": loc},
                inventory_columns={
                    "name": loc,
                    "type": sanitize_text(box.get("boxType") or box.get("type"), "Drive Box", 80),
                    "model": _opt_str(box.get("partNumber"), 64),
                    "serial": _opt_str(box.get("serialNumber"), 64),
                },
                status_columns={
                    "state": _opt_str(box.get("status"), 64),
                },
            )

    if section_hitachi_vsp_rest_drives:
        for loc, drv in sorted(section_hitachi_vsp_rest_drives.items()):
            yield TableRow(
                path=["hardware", "storage", "disks"],
                key_columns={
                    "controller": sanitize_text(drv.get("parityGroupId"), "-", 32),
                    "drive_index": loc,
                },
                inventory_columns={
                    "product": _opt_str(drv.get("driveType"), 64),
                    "type": _opt_str(drv.get("driveTypeName") or drv.get("driveMediaType"), 48),
                    "serial": _opt_str(drv.get("serialNumber"), 64),
                    "firmware": _opt_str(drv.get("firmwareRevision"), 32),
                    "usage": _opt_str(drv.get("usageType"), 24),
                },
                status_columns={
                    "state": _opt_str(drv.get("status"), 24),
                },
            )

    if section_hitachi_vsp_rest_ports:
        seen_logins: dict[tuple[str, str], tuple[dict[str, Any], bool]] = {}
        for port_id, port in sorted(section_hitachi_vsp_rest_ports.items()):
            raw_attrs = port.get("portAttributes")
            if isinstance(raw_attrs, list):
                attrs_str = ", ".join(s for a in raw_attrs if (s := sanitize_text(a, "", 24)))
            else:
                attrs_str = sanitize_text(raw_attrs, "", 64)
            yield TableRow(
                path=["hardware", "storage", "ports"],
                key_columns={"port_id": port_id},
                inventory_columns={
                    "type": _opt_str(port.get("portType"), 32),
                    "speed": _opt_str(port.get("portSpeed"), 24),
                    "wwn": _opt_str(port.get("wwn"), 48),
                    "attributes": attrs_str or None,
                },
            )
            for lg in ensure_dict_list(port.get("logins")):
                ident = extract_login_identifier(lg)
                if not ident:
                    continue
                is_online = safe_bool(lg.get("isLoggedIn"), False)
                login_key = (port_id, ident)
                prev = seen_logins.get(login_key)
                if prev is None or (is_online and not prev[1]):
                    seen_logins[login_key] = (lg, is_online)

        for (port_id, ident), (lg, is_online) in sorted(seen_logins.items()):
            yield TableRow(
                path=["hardware", "storage", "host_logins"],
                key_columns={
                    "port_id": port_id,
                    "initiator": ident,
                },
                inventory_columns={
                    "nickname": _opt_str(lg.get("wwnNickName"), 64, strip_dash=True),
                    "host_group": _opt_str(lg.get("hostGroupName") or lg.get("hostGroupId"), 64, strip_dash=True),
                    "host_group_id": _opt_str(lg.get("hostGroupId"), 32, strip_dash=True),
                    "host_mode": _opt_str(lg.get("hostMode"), 32, strip_dash=True),
                },
                status_columns={
                    "state": "Online" if is_online else "Offline",
                },
            )


inventory_plugin_hitachi_vsp_rest = InventoryPlugin(
    name="hitachi_vsp_rest",
    sections=[
        "hitachi_vsp_rest_system",
        "hitachi_vsp_rest_components",
        "hitachi_vsp_rest_drives",
        "hitachi_vsp_rest_ports",
    ],
    inventory_function=inventory_hitachi_vsp_rest,
)
