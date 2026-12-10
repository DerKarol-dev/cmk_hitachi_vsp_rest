"""Hitachi VSP GUM Platform REST-API Simulator profiles and live scenarios."""

from __future__ import annotations

import copy
from typing import Any

VALID_SCENARIOS = ("healthy", "degraded", "critical")

_PROFILE_DEFS: dict[str, dict[str, Any]] = {
    "vsp_g700": {
        "storageDeviceId": "836000412345",
        "model": "VSP G700",
        "serialNumber": 412345,
        "dkcMicroVersion": "83-05-44/00",
        "svpIp": "192.168.100.10",
        "ctl1Ip": "192.168.100.11",
        "ctl2Ip": "192.168.100.12",
        "isSecure": True,
        "communicationModes": [{"communicationMode": "fc"}],
    },
    "vsp_e990": {
        "storageDeviceId": "936000598765",
        "model": "VSP E990",
        "serialNumber": 598765,
        "dkcMicroVersion": "93-06-21/00",
        "svpIp": "192.168.101.10",
        "ctl1Ip": "192.168.101.11",
        "ctl2Ip": "192.168.101.12",
        "isSecure": True,
        "communicationModes": [{"communicationMode": "fc"}, {"communicationMode": "iscsi"}],
    },
}


class StorageProfile:
    """Mutable Hitachi VSP storage profile supporting live scenario switching."""

    def __init__(self, profile_name: str = "vsp_g700", scenario: str = "healthy") -> None:
        if profile_name not in _PROFILE_DEFS:
            raise ValueError(f"Unknown profile {profile_name!r}. Valid: {', '.join(_PROFILE_DEFS)}")
        if scenario not in VALID_SCENARIOS:
            raise ValueError(f"Unknown scenario {scenario!r}. Valid: {', '.join(VALID_SCENARIOS)}")
        self.profile_name = profile_name
        self.meta = copy.deepcopy(_PROFILE_DEFS[profile_name])
        self.storage_device_id: str = self.meta["storageDeviceId"]
        self.scenario = scenario

    def set_scenario(self, scenario: str) -> None:
        if scenario not in VALID_SCENARIOS:
            raise ValueError(f"Invalid scenario {scenario!r}. Valid: {', '.join(VALID_SCENARIOS)}")
        self.scenario = scenario

    def get_storages(self) -> dict[str, Any]:
        return {"data": [copy.deepcopy(self.meta)]}

    def get_storage_detail(self) -> dict[str, Any]:
        return copy.deepcopy(self.meta)

    def get_components(self) -> dict[str, Any]:
        ctl2_status = "Normal"
        ctl2_temp_status = "Normal"
        psu2_status = "Normal"
        psu2_input = "Normal"
        fan2_status = "Normal"
        bkmf2_status = "Normal"
        bkmf2_bat_status = "Normal"

        if self.scenario == "degraded":
            psu2_status = "Warning"
            psu2_input = "Warning"
            bkmf2_bat_status = "Charging"
        elif self.scenario == "critical":
            ctl2_status = "Warning"
            ctl2_temp_status = "Warning"
            psu2_status = "Failed"
            psu2_input = "Fault"
            fan2_status = "Failed"
            bkmf2_status = "Fault"
            bkmf2_bat_status = "Failed"

        return {
            "ctls": [
                {
                    "ctlId": "CTL1",
                    "location": "CTL1",
                    "type": "CTL",
                    "status": "Normal",
                    "temperature": 38,
                    "temperatureStatus": "Normal",
                    "partNumber": "PWB-CTL-01",
                    "serialNumber": f"{self.meta['serialNumber']}C1",
                    "chbs": [
                        {"chbId": "CHB-1A", "location": "CTL1-CHB1A", "type": "FC 32Gbps", "status": "Normal"},
                        {"chbId": "CHB-1B", "location": "CTL1-CHB1B", "type": "FC 32Gbps", "status": "Normal"},
                    ],
                    "dkbs": [
                        {"dkbId": "DKB-1A", "location": "CTL1-DKB1A", "type": "SAS 12Gbps", "status": "Normal"},
                    ],
                    "lanbs": [
                        {"lanbId": "LANB-1A", "location": "CTL1-LANB1A", "type": "1GbE", "status": "Normal"},
                    ],
                },
                {
                    "ctlId": "CTL2",
                    "location": "CTL2",
                    "type": "CTL",
                    "status": ctl2_status,
                    "temperature": 49 if self.scenario == "critical" else 39,
                    "temperatureStatus": ctl2_temp_status,
                    "partNumber": "PWB-CTL-01",
                    "serialNumber": f"{self.meta['serialNumber']}C2",
                    "chbs": [
                        {"chbId": "CHB-2A", "location": "CTL2-CHB2A", "type": "FC 32Gbps", "status": "Normal"},
                    ],
                    "dkbs": [
                        {"dkbId": "DKB-2A", "location": "CTL2-DKB2A", "type": "SAS 12Gbps", "status": "Normal"},
                    ],
                    "lanbs": [
                        {"lanbId": "LANB-2A", "location": "CTL2-LANB2A", "type": "1GbE", "status": "Normal"},
                    ],
                },
            ],
            "psus": [
                {
                    "psuId": "PSU1",
                    "location": "DKC-PSU1",
                    "parentLocation": "DKC",
                    "type": "AC-DC PSU",
                    "status": "Normal",
                    "inputPowerStatus": "Normal",
                    "partNumber": "PWR-DKC-01",
                    "serialNumber": "PS0001",
                },
                {
                    "psuId": "PSU2",
                    "location": "DKC-PSU2",
                    "parentLocation": "DKC",
                    "type": "AC-DC PSU",
                    "status": psu2_status,
                    "inputPowerStatus": psu2_input,
                    "partNumber": "PWR-DKC-01",
                    "serialNumber": "PS0002",
                },
            ],
            "fans": [
                {
                    "fanId": "FAN1",
                    "location": "DKC-FAN1",
                    "parentLocation": "DKC",
                    "type": "Cooling Fan",
                    "status": "Normal",
                    "partNumber": "FAN-DKC-01",
                },
                {
                    "fanId": "FAN2",
                    "location": "DKC-FAN2",
                    "parentLocation": "DKC",
                    "type": "Cooling Fan",
                    "status": fan2_status,
                    "partNumber": "FAN-DKC-01",
                },
            ],
            "bkmfs": [
                {
                    "bkmfId": "BKMF1",
                    "location": "CTL1-BKMF1",
                    "parentLocation": "CTL1",
                    "type": "Cache Backup Module",
                    "status": "Normal",
                    "batteryStatus": "Normal",
                    "aclfInstalled": True,
                    "batteries": [{"location": "CTL1-BAT1", "life": 95, "status": "Normal"}],
                },
                {
                    "bkmfId": "BKMF2",
                    "location": "CTL2-BKMF1",
                    "parentLocation": "CTL2",
                    "type": "Cache Backup Module",
                    "status": bkmf2_status,
                    "batteryStatus": bkmf2_bat_status,
                    "aclfInstalled": True,
                    "batteries": [
                        {
                            "location": "CTL2-BAT1",
                            "life": 15 if self.scenario == "critical" else 88,
                            "status": bkmf2_bat_status,
                        }
                    ],
                },
            ],
            "dkus": [
                {
                    "dkuId": "DKU00",
                    "location": "DKU-00",
                    "boxType": "DBS",
                    "type": "2U NVMe Drive Box",
                    "status": "Normal",
                    "drivesCount": 24,
                    "partNumber": "DKU-NVME-24",
                    "serialNumber": "DKU0001",
                },
            ],
        }

    def get_drives(self) -> dict[str, Any]:
        drv3_status = "Normal"
        drv4_status = "Normal"
        if self.scenario == "degraded":
            drv3_status = "Warning"
        elif self.scenario == "critical":
            drv3_status = "Warning"
            drv4_status = "Blocked"

        return {
            "data": [
                {
                    "driveLocationId": "0-0-0",
                    "driveTypeName": "NVMe SSD 3.8TB",
                    "driveType": "SSD",
                    "driveMediaType": "NVMe",
                    "driveSpeed": 0,
                    "totalCapacity": 3840,
                    "usageType": "DATA",
                    "status": "Normal",
                    "parityGroupId": "1-1",
                    "serialNumber": "NVME0001",
                    "firmwareRevision": "A100",
                },
                {
                    "driveLocationId": "0-0-1",
                    "driveTypeName": "NVMe SSD 3.8TB",
                    "driveType": "SSD",
                    "driveMediaType": "NVMe",
                    "driveSpeed": 0,
                    "totalCapacity": 3840,
                    "usageType": "DATA",
                    "status": "Normal",
                    "parityGroupId": "1-1",
                    "serialNumber": "NVME0002",
                    "firmwareRevision": "A100",
                },
                {
                    "driveLocationId": "0-0-2",
                    "driveTypeName": "NVMe SSD 3.8TB",
                    "driveType": "SSD",
                    "driveMediaType": "NVMe",
                    "driveSpeed": 0,
                    "totalCapacity": 3840,
                    "usageType": "DATA",
                    "status": drv3_status,
                    "parityGroupId": "1-1",
                    "serialNumber": "NVME0003",
                    "firmwareRevision": "A100",
                },
                {
                    "driveLocationId": "0-0-3",
                    "driveTypeName": "NVMe SSD 3.8TB",
                    "driveType": "SSD",
                    "driveMediaType": "NVMe",
                    "driveSpeed": 0,
                    "totalCapacity": 3840,
                    "usageType": "SPARE",
                    "status": drv4_status,
                    "parityGroupId": "",
                    "serialNumber": "NVME0004",
                    "firmwareRevision": "A100",
                },
            ]
        }

    def get_alerts(self, alert_type: str) -> dict[str, Any]:
        if self.scenario == "healthy":
            return {"data": []}

        if self.scenario == "degraded" and alert_type == "DKC":
            return {
                "data": [
                    {
                        "alertIndex": 1,
                        "alertId": "SIM-218001",
                        "occurenceTime": "2026-12-10T09:30:00Z",
                        "referenceCode": "218001",
                        "errorLevel": "Moderate",
                        "errorSection": "Power Supply",
                        "errorDetail": "PSU2 input voltage fluctuation detected",
                        "location": "DKC-PSU2",
                        "actionCodes": "Check AC power feed on PSU2",
                    }
                ]
            }

        if self.scenario == "critical":
            if alert_type == "DKC":
                return {
                    "data": [
                        {
                            "alertIndex": 10,
                            "alertId": "SIM-412001",
                            "occurenceTime": "2026-12-10T10:00:00Z",
                            "referenceCode": "412001",
                            "errorLevel": "Acute",
                            "errorSection": "Power Supply",
                            "errorDetail": "PSU2 hardware failure",
                            "location": "DKC-PSU2",
                            "actionCodes": "Replace PSU2 immediately",
                        },
                        {
                            "alertIndex": 11,
                            "alertId": "SIM-413002",
                            "occurenceTime": "2026-12-10T10:01:00Z",
                            "referenceCode": "413002",
                            "errorLevel": "Serious",
                            "errorSection": "Cooling Fan",
                            "errorDetail": "FAN2 stopped",
                            "location": "DKC-FAN2",
                            "actionCodes": "Replace FAN2",
                        },
                    ]
                }
            if alert_type == "DKU":
                return {
                    "data": [
                        {
                            "alertIndex": 12,
                            "alertId": "SIM-305100",
                            "occurenceTime": "2026-12-10T10:02:00Z",
                            "referenceCode": "305100",
                            "errorLevel": "Serious",
                            "errorSection": "Drive",
                            "errorDetail": "Drive 0-0-3 blocked",
                            "location": "0-0-3",
                            "actionCodes": "Replace drive 0-0-3",
                        }
                    ]
                }

        return {"data": []}
