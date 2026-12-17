"""Hitachi VSP GUM Platform REST-API Simulator profiles and live scenarios."""

from __future__ import annotations

import copy
from typing import Any

VALID_SCENARIOS = ("healthy", "degraded", "critical")

_PROFILE_DEFS: dict[str, dict[str, Any]] = {
    "vsp_g350": {
        "storageDeviceId": "882000350123",
        "model": "VSP G350",
        "serialNumber": 350123,
        "dkcMicroVersion": "88-08-21/00",
        "svpIp": "",
        "ctl1Ip": "",
        "ctl2Ip": "",
        "isSecure": True,
        "g350_real_schema": True,
        "communicationModes": [{"communicationMode": "lanConnectionMode"}],
    },
    "vsp_e590": {
        "storageDeviceId": "934000590456",
        "model": "VSP E790",
        "serialNumber": 590456,
        "dkcMicroVersion": "93-07-31/00",
        "svpIp": "",
        "ctl1Ip": "",
        "ctl2Ip": "",
        "isSecure": True,
        "e_series_real_schema": True,
        "communicationModes": [{"communicationMode": "lanConnectionMode"}],
    },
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
    "vsp_one_b28": {
        "storageDeviceId": "A34000800556",
        "model": "VSP One B28",
        "serialNumber": 800556,
        "dkcMicroVersion": "A3-05-42/00",
        "ip": "",
        "ctlLocation": "CTL01",
        "isSecure": True,
        "vsp_one_dkcs_schema": True,
        "communicationModes": [{"communicationMode": "lanConnectionMode"}],
    },
    "vsp_one_simple": {
        "storageDeviceId": "960000800557",
        "model": "VSP One B28",
        "serialNumber": 800557,
        "dkcMicroVersion": "A3-05-42/00",
        "ctl1Ip": "",
        "ctl2Ip": "",
        "isSecure": True,
        "simple_only": True,
        "communicationModes": [{"communicationMode": "fc"}, {"communicationMode": "nvme_tcp"}],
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
        if self.meta.get("g350_real_schema"):
            return self._get_g350_real_components()
        if self.meta.get("e_series_real_schema"):
            return self._get_e790_real_components()
        if self.meta.get("vsp_one_dkcs_schema"):
            return self._get_vsp_one_real_components()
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
        if self.meta.get("g350_real_schema"):
            drv3_status = "NML"
            if self.scenario == "degraded":
                drv3_status = "CPY"
            elif self.scenario == "critical":
                drv3_status = "BLK"
            return {
                "data": [
                    {
                        "driveLocationId": f"0-{i}",
                        "driveTypeName": "SAS",
                        "driveSpeed": 10000,
                        "totalCapacity": 600,
                        "driveType": "DKR5D-J600SS",
                        "usageType": "SPARE" if i == 3 else "DATA",
                        "status": drv3_status if i == 2 else "NML",
                        "parityGroupId": "" if i == 3 else "1-2",
                        "serialNumber": f"G350SAS00{i}",
                    }
                    for i in range(4)
                ]
            }
        if self.meta.get("e_series_real_schema"):
            drv3_status = "NML"
            if self.scenario == "degraded":
                drv3_status = "CPY"
            elif self.scenario == "critical":
                drv3_status = "BLK"
            return {
                "data": [
                    {
                        "driveLocationId": f"0-{i}",
                        "driveTypeName": "SSD",
                        "totalCapacity": 15000,
                        "driveType": "SNB5B-R15RNC",
                        "usageType": "SPARE" if i == 8 else "DATA",
                        "status": drv3_status if i == 2 else "NML",
                        "parityGroupId": "" if i == 8 else "1-1",
                        "serialNumber": f"E790NVME0{i}",
                    }
                    for i in range(9)
                ]
            }
        if self.meta.get("vsp_one_dkcs_schema"):
            drv3_status = "NML"
            if self.scenario == "degraded":
                drv3_status = "CPY"
            elif self.scenario == "critical":
                drv3_status = "BLK"
            return {
                "data": [
                    {
                        "driveLocationId": f"0-{i}",
                        "driveTypeName": "SSD",
                        "totalCapacity": 3800,
                        "driveType": "SNM5C-R3R8NC",
                        "usageType": "SPARE" if i == 8 else "DATA",
                        "status": drv3_status if i == 2 else "NML",
                        "parityGroupId": "" if i == 8 else "1-1",
                        "serialNumber": f"VSP1SSD00{i}",
                    }
                    for i in range(9)
                ]
            }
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

    def get_health_status(self) -> dict[str, Any]:
        pool_status = "Normal"
        if self.scenario == "degraded":
            pool_status = "Warning"
        elif self.scenario == "critical":
            pool_status = "Error"
        return {
            "data": [
                {"object": "pool", "status": pool_status},
                {"object": "snapshot", "status": "Normal"},
            ]
        }

    def get_simple_drives(self) -> dict[str, Any]:
        if self.meta.get("vsp_one_dkcs_schema"):
            drv3_status = "NML"
            if self.scenario == "degraded":
                drv3_status = "CPY"
            elif self.scenario == "critical":
                drv3_status = "BLK"
            return {
                "data": [
                    {
                        "driveLocationId": f"0-{i}",
                        "driveTypeName": "SSD",
                        "totalCapacity": 3800,
                        "driveType": "SNM5C-R3R8NC",
                        "usageType": "SPARE" if i == 8 else "DATA",
                        "status": drv3_status if i == 2 else "NML",
                        "parityGroupId": "" if i == 8 else "1-1",
                        "serialNumber": f"VSP1SSD00{i}",
                    }
                    for i in range(9)
                ]
            }
        drv3_status = "Normal"
        if self.scenario == "degraded":
            drv3_status = "Warning"
        elif self.scenario == "critical":
            drv3_status = "Blocked"
        return {
            "data": [
                {
                    "id": "0-0",
                    "driveInterface": "NVMe",
                    "driveTypeCode": "SNM5C-R3R8NC",
                    "driveCapacity": 3840,
                    "useOfTheDrive": "data",
                    "status": "Normal",
                    "poolId": 0,
                    "serialNumber": "VSP1DRV01",
                },
                {
                    "id": "0-1",
                    "driveInterface": "NVMe",
                    "driveTypeCode": "SNM5C-R3R8NC",
                    "driveCapacity": 3840,
                    "useOfTheDrive": "data",
                    "status": drv3_status,
                    "poolId": 0,
                    "serialNumber": "VSP1DRV02",
                },
                {
                    "id": "0-2",
                    "driveInterface": "NVMe",
                    "driveTypeCode": "SNM5C-R3R8NC",
                    "driveCapacity": 3840,
                    "useOfTheDrive": "spare",
                    "status": "Normal",
                    "serialNumber": "VSP1DRV03",
                },
            ]
        }

    def get_ports(self, include_logins: bool = True) -> dict[str, Any]:
        esxi01_online = self.scenario != "critical"
        esxi02_online = self.scenario == "healthy"
        ports: list[dict[str, Any]] = [
            {
                "portId": "CL1-A",
                "portType": "FIBRE",
                "portAttributes": ["TAR"],
                "portSpeed": "32G",
                "loopId": "EF",
                "fabricMode": True,
                "portConnection": "PtoP",
                "lunSecuritySetting": True,
                "wwn": "50060e80124e3b00",
            },
            {
                "portId": "CL2-A",
                "portType": "FIBRE",
                "portAttributes": ["TAR"],
                "portSpeed": "32G",
                "loopId": "E8",
                "fabricMode": True,
                "portConnection": "PtoP",
                "lunSecuritySetting": True,
                "wwn": "50060e80124e3b10",
            },
        ]
        if include_logins:
            ports[0]["logins"] = [
                {
                    "loginWwn": "C05076087D5A0012",
                    "wwnNickName": "esxi01",
                    "hostGroupId": "CL1-A,1",
                    "isLoggedIn": esxi01_online,
                },
                {
                    "loginWwn": "C05076087D5A0099",
                    "wwnNickName": "esxi02",
                    "hostGroupId": "CL1-A,2",
                    "isLoggedIn": esxi02_online,
                },
            ]
            ports[1]["logins"] = [
                {
                    "loginWwn": "C05076087D5A0013",
                    "wwnNickName": "esxi01",
                    "hostGroupId": "CL2-A,1",
                    "isLoggedIn": True,
                },
            ]
        return {"data": ports}

    def get_host_groups(self) -> dict[str, Any]:
        return {
            "data": [
                {
                    "hostGroupId": "CL1-A,1",
                    "portId": "CL1-A",
                    "hostGroupNumber": 1,
                    "hostGroupName": "esxi-cluster01",
                    "hostMode": "VMWARE_EX",
                },
                {
                    "hostGroupId": "CL1-A,2",
                    "portId": "CL1-A",
                    "hostGroupNumber": 2,
                    "hostGroupName": "esxi-cluster02",
                    "hostMode": "VMWARE_EX",
                },
                {
                    "hostGroupId": "CL2-A,1",
                    "portId": "CL2-A",
                    "hostGroupNumber": 1,
                    "hostGroupName": "esxi-cluster01",
                    "hostMode": "VMWARE_EX",
                },
            ]
        }

    def _get_g350_real_components(self) -> dict[str, Any]:
        """Faithful VSP G350 (88-08-21/00) /components/instance payload schema."""
        ctl2_status = "Normal"
        ctl2_temp_status = "Normal"
        psu2_status = "Normal"
        fan20_status = "Normal"
        bkm2_status = "Normal"
        bat2_status = "Normal"
        chb2a_status = "Normal"
        cfm2_status = "Normal"
        sfp3a_status = "Normal"
        db00_led = "OFF"
        power_w = 339

        if self.scenario == "degraded":
            psu2_status = "Warning"
            bat2_status = "Charging"
            db00_led = "ON"
            power_w = 362
        elif self.scenario == "critical":
            ctl2_status = "Warning"
            ctl2_temp_status = "Warning"
            psu2_status = "Failed"
            fan20_status = "Failed"
            bkm2_status = "Fault"
            bat2_status = "Failed"
            chb2a_status = "Fault"
            cfm2_status = "Failed"
            sfp3a_status = "Fault"
            db00_led = "ON"
            power_w = 385

        return {
            "system": {"powerConsumption": power_w},
            "ctls": [
                {
                    "location": "CTL1",
                    "status": "Normal",
                    "temperature": 18,
                    "temperatureStatus": "Normal",
                    "charge": 100,
                    "type": "Controller Board",
                },
                {
                    "location": "CTL2",
                    "status": ctl2_status,
                    "temperature": 31 if self.scenario == "critical" else 18,
                    "temperatureStatus": ctl2_temp_status,
                    "charge": 100,
                    "type": "Controller Board",
                },
            ],
            "cacheMemories": [
                {"location": "CTL1 CMG0", "status": "Normal", "cacheSize": 64},
                {"location": "CTL2 CMG0", "status": "Normal", "cacheSize": 64},
            ],
            "chbs": [
                {"location": "CHB-1A", "status": "Normal", "type": "32G Ready 4Port FC"},
                {"location": "CHB-1B", "status": "Normal", "type": "10G 2Port iSCSI (Copper)"},
                {"location": "CHB-2A", "status": chb2a_status, "type": "32G Ready 4Port FC"},
                {"location": "CHB-2B", "status": "Normal", "type": "10G 2Port iSCSI (Copper)"},
            ],
            "cacheFlashMemories": [
                {"location": "CFM-1", "status": "Normal", "type": "BM25"},
                {"location": "CFM-2", "status": cfm2_status, "type": "BM25"},
            ],
            "dkbs": [],
            "lanbs": [],
            "sfps": [
                {"portId": "1A", "status": "Normal", "type": "Short Wave", "speed": "32 Gbps", "portCondition": "Available (Connected)"},
                {"portId": "3A", "status": sfp3a_status, "type": "Short Wave", "speed": "32 Gbps", "portCondition": "Available (Connected)"},
                {"portId": "5A", "status": "Normal", "type": "Short Wave", "speed": "32 Gbps", "portCondition": "Available (Connected)"},
                {"portId": "7A", "status": "Normal", "type": "Short Wave", "speed": "32 Gbps", "portCondition": "Available (Not Connected)"},
            ],
            "bkmfs": [
                {
                    "location": "BKM-1",
                    "status": "Normal",
                    "batteries": [{"location": "BAT-1", "status": "Normal", "life": 35}],
                },
                {
                    "location": "BKM-2",
                    "status": bkm2_status,
                    "batteries": [{"location": "BAT-2", "status": bat2_status, "life": 35}],
                },
            ],
            "dkcpss": [
                {"location": "DKCPS1", "status": "Normal"},
                {"location": "DKCPS2", "status": psu2_status},
            ],
            "driveBoxes": [
                {
                    "location": "DB-00",
                    "type": "DBS",
                    "led": db00_led,
                    "drives": [
                        {"location": "HDD00-00", "modelCode": "DKR5D-J600SS", "status": "Normal", "usage": "DATA", "recomendReplacement": 0},
                        {"location": "HDD00-01", "modelCode": "DKR5D-J600SS", "status": "Normal", "usage": "DATA", "recomendReplacement": 0},
                        {"location": "HDD00-02", "modelCode": "DKR5D-J600SS", "status": "Normal", "usage": "DATA", "recomendReplacement": 0},
                        {"location": "HDD00-03", "modelCode": "DKR5D-J600SS", "status": "Normal", "usage": "SPARE", "recomendReplacement": 0},
                    ],
                    "encs": [],
                    "dbps": [],
                }
            ],
            "fans": [
                {"location": "FAN-10", "status": "Normal"},
                {"location": "FAN-11", "status": "Normal"},
                {"location": "FAN-20", "status": fan20_status},
                {"location": "FAN-21", "status": "Normal"},
            ],
            "upsMode": "Standard Mode",
            "pecbs": [],
            "chbb": {},
            "pcps": [],
            "swpks": [],
            "chbbfans": [],
            "chbbpss": [],
        }

    def _get_e790_real_components(self) -> dict[str, Any]:
        """Faithful VSP E590/E790 (93-07-31/00) /components/instance payload schema."""
        comp = self._get_g350_real_components()
        comp["system"]["powerConsumption"] = (
            974 if self.scenario == "healthy" else (1020 if self.scenario == "degraded" else 1080)
        )
        for ctl in comp["ctls"]:
            ctl["type"] = "Encryption Controller Board for NVMe"
            ctl["temperature"] = 23 if ctl["location"] == "CTL1" or self.scenario != "critical" else 34
        comp["cacheMemories"] = [
            {"location": "CTL1 CMG0", "status": "Normal", "cacheSize": 192},
            {"location": "CTL1 CMG1", "status": "Normal", "cacheSize": 192},
            {"location": "CTL2 CMG0", "status": "Normal", "cacheSize": 192},
            {"location": "CTL2 CMG1", "status": "Normal", "cacheSize": 192},
        ]
        comp["chbs"] = [
            {"location": "CHB-1A", "status": "Normal", "type": "32G Ready 4Port FC"},
            {"location": "CHB-1B", "status": "Normal", "type": "32G Ready 4Port FC"},
            {"location": "CHB-1C", "status": "Normal", "type": "10G 2Port iSCSI (Copper)"},
            {"location": "CHB-2A", "status": "Fault" if self.scenario == "critical" else "Normal", "type": "32G Ready 4Port FC"},
            {"location": "CHB-2B", "status": "Normal", "type": "32G Ready 4Port FC"},
            {"location": "CHB-2C", "status": "Normal", "type": "10G 2Port iSCSI (Copper)"},
        ]
        for cfm in comp["cacheFlashMemories"]:
            cfm["type"] = "BM70"
        for bkm in comp["bkmfs"]:
            bkm["type"] = "-"
            for bat in bkm["batteries"]:
                bat["life"] = 16
        comp["driveBoxes"][0]["type"] = "DBN"
        comp["driveBoxes"][0]["drives"] = [
            {"location": f"HDD00-0{i}", "modelCode": "SNB5B-R15RNC", "status": "Normal", "usage": "DATA", "recomendReplacement": 0}
            for i in range(9)
        ]
        return comp

    def _get_vsp_one_real_components(self) -> dict[str, Any]:
        """Faithful VSP One B26/B28 (A3-05-42/00) /components/instance payload with dkcs[] nesting."""
        ctl2_status = "Normal"
        psu2_status = "Normal"
        fan20_status = "Normal"
        bkm2_status = "Normal"
        bat2_status = "Normal"
        sfp3a_status = "Normal"
        db00_led = "OFF"
        power_w = 620

        if self.scenario == "degraded":
            psu2_status = "Warning"
            bat2_status = "Charging"
            db00_led = "ON"
            power_w = 655
        elif self.scenario == "critical":
            ctl2_status = "Warning"
            psu2_status = "Failed"
            fan20_status = "Failed"
            bkm2_status = "Fault"
            bat2_status = "Failed"
            sfp3a_status = "Fault"
            db00_led = "ON"
            power_w = 690

        return {
            "system": {"powerConsumption": power_w},
            "dkcs": [
                {
                    "led": "-",
                    "location": "DKC0",
                    "type": "RH20K-M2/ML2/ML2J",
                    "ctls": [
                        {
                            "location": "CTL01",
                            "status": "Normal",
                            "temperature": 23,
                            "temperatureStatus": "Normal",
                            "charge": 100,
                            "type": "Controller Board with Compression Accelerator(CTLAS)",
                        },
                        {
                            "location": "CTL02",
                            "status": ctl2_status,
                            "temperature": 36 if self.scenario == "critical" else 23,
                            "temperatureStatus": ctl2_status,
                            "charge": 100,
                            "type": "Controller Board with Compression Accelerator(CTLAS)",
                        },
                    ],
                    "cacheMemories": [
                        {"location": "CTL01 CMG0", "status": "Normal", "cacheSize": 128},
                        {"location": "CTL01 CMG1", "status": "Normal", "cacheSize": 128},
                        {"location": "CTL02 CMG0", "status": "Normal", "cacheSize": 128},
                        {"location": "CTL02 CMG1", "status": "Normal", "cacheSize": 128},
                    ],
                    "cacheFlashMemories": [
                        {"location": "CFM-01", "status": "Normal", "type": "BMA0"},
                        {"location": "CFM-02", "status": "Normal", "type": "BMA0"},
                    ],
                    "dkbs": [],
                    "chbs": [
                        {"location": "CHB-01A", "status": "Normal", "type": "Fibre 64Gbps Channel Board [4F64]"},
                        {"location": "CHB-02A", "status": "Normal", "type": "Fibre 64Gbps Channel Board [4F64]"},
                    ],
                    "sfps": [
                        {"portId": "1A", "status": "Normal", "type": "Short Wave", "speed": "64 Gbps", "portCondition": "Available (Connected)"},
                        {"portId": "3A", "status": sfp3a_status, "type": "Short Wave", "speed": "64 Gbps", "portCondition": "Available (Connected)"},
                        {"portId": "5A", "status": "Normal", "type": "Short Wave", "speed": "64 Gbps", "portCondition": "Available (Connected)"},
                        {"portId": "2A", "status": "Normal", "type": "Short Wave", "speed": "64 Gbps", "portCondition": "Available (Connected)"},
                    ],
                    "bkmfs": [
                        {
                            "location": "BKM-01",
                            "type": "-",
                            "status": "Normal",
                            "batteries": [{"location": "BAT-01", "status": "Normal", "life": 89}],
                        },
                        {
                            "location": "BKM-02",
                            "type": "-",
                            "status": bkm2_status,
                            "batteries": [{"location": "BAT-02", "status": bat2_status, "life": 89}],
                        },
                    ],
                    "fans": [
                        {"location": "FAN-010", "status": "Normal"},
                        {"location": "FAN-011", "status": "Normal"},
                        {"location": "FAN-020", "status": fan20_status},
                        {"location": "FAN-021", "status": "Normal"},
                    ],
                    "hies": [],
                    "dkcpss": [
                        {"location": "DKCPS01", "status": "Normal"},
                        {"location": "DKCPS02", "status": psu2_status},
                    ],
                    "upsMode": "Standard Mode",
                    "encryptionPolicy": 1,
                }
            ],
            "driveBoxes": [
                {
                    "location": "DB-00",
                    "type": "DBN2",
                    "led": db00_led,
                    "drives": [
                        {"location": f"Drive00-0{i}", "modelCode": "SNM5C-R3R8NC", "status": "Normal", "usage": "DATA"}
                        for i in range(9)
                    ],
                    "encs": [],
                    "dbps": [],
                }
            ],
            "hsnbxs": [],
            "xPaths": [],
        }
