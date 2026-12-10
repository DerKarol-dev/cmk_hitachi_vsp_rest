"""HW/SW Inventory plugin for Hitachi VSP REST API (System, Controllers, Drive Boxes, Drives)."""

from typing import Any

from cmk.agent_based.v2 import (
    Attributes,
    InventoryPlugin,
    InventoryResult,
    TableRow,
)

from cmk_addons.plugins.hitachi_vsp_rest.agent_based.common import (
    is_not_installed,
    sanitize_text,
)


def _opt_str(value: Any, max_len: int = 80) -> str | None:
    cleaned = sanitize_text(value, "", max_len)
    return cleaned if cleaned else None


def inventory_hitachi_vsp_rest(
    section_hitachi_vsp_rest_system: dict[str, Any] | None,
    section_hitachi_vsp_rest_components: dict[str, dict[str, dict[str, Any]]] | None,
    section_hitachi_vsp_rest_drives: dict[str, dict[str, Any]] | None,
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


inventory_plugin_hitachi_vsp_rest = InventoryPlugin(
    name="hitachi_vsp_rest",
    sections=[
        "hitachi_vsp_rest_system",
        "hitachi_vsp_rest_components",
        "hitachi_vsp_rest_drives",
    ],
    inventory_function=inventory_hitachi_vsp_rest,
)
