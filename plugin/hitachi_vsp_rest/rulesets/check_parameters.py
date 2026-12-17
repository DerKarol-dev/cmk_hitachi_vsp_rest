# Copyright (C) 2026 DerKarol
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check and discovery parameter rulesets for Hitachi VSP REST-API plugins."""

from __future__ import annotations

from cmk.rulesets.v1 import Help, Label, Title
from cmk.rulesets.v1.form_specs import (
    BooleanChoice,
    DefaultValue,
    DictElement,
    Dictionary,
    Integer,
    LevelDirection,
    LevelsType,
    List,
    MultipleChoice,
    MultipleChoiceElement,
    Percentage,
    ServiceState,
    SimpleLevels,
    SingleChoice,
    SingleChoiceElement,
    String,
    validators,
)
from cmk.rulesets.v1.rule_specs import (
    CheckParameters,
    DiscoveryParameters,
    HostAndItemCondition,
    HostCondition,
    Topic,
)


def _system_form() -> Dictionary:
    return Dictionary(
        elements={
            "state_failover": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("Monitoring state when connected via secondary controller (CTL2 failover)"),
                    help_text=Help(
                        "State reported by the 'Storage System' service when the primary controller "
                        "(CTL1) is unreachable and the agent automatically failed over to CTL2. Default: WARN."
                    ),
                    prefill=DefaultValue(ServiceState.WARN),
                ),
            ),
        }
    )


rule_spec_hitachi_vsp_rest_system = CheckParameters(
    name="hitachi_vsp_rest_system",
    title=Title("Hitachi VSP REST Storage System"),
    topic=Topic.STORAGE,
    parameter_form=_system_form,
    condition=HostCondition(),
)


def _alerts_form() -> Dictionary:
    return Dictionary(
        elements={
            "state_acute": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("Monitoring state for Acute SIMs"),
                    prefill=DefaultValue(ServiceState.CRIT),
                ),
            ),
            "state_serious": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("Monitoring state for Serious SIMs"),
                    prefill=DefaultValue(ServiceState.CRIT),
                ),
            ),
            "state_moderate": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("Monitoring state for Moderate SIMs"),
                    prefill=DefaultValue(ServiceState.WARN),
                ),
            ),
            "state_service": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("Monitoring state for Service / Minor SIMs"),
                    prefill=DefaultValue(ServiceState.WARN),
                ),
            ),
            "state_permission_denied": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("Monitoring state when /alerts returns HTTP 403 (permission denied)"),
                    help_text=Help(
                        "Hitachi VSP G-series, E-series, and VSP One arrays return HTTP 403 (KART40056-E) "
                        "on /alerts unless the account holds Support Personnel privileges. Default: OK "
                        "(hardware faults are still covered by all component and drive checks)."
                    ),
                    prefill=DefaultValue(ServiceState.OK),
                ),
            ),
            "ignore_reference_codes": DictElement(
                required=False,
                parameter_form=List(
                    title=Title("Ignore specific SIM reference codes"),
                    help_text=Help(
                        "List of Hitachi SIM reference codes to ignore (accepts hex like '7D0700' "
                        "or '0x7D0700' as well as decimal numbers like '8193792'). Ignored SIMs "
                        "are still listed in the service details for visibility."
                    ),
                    element_template=String(
                        title=Title("SIM Reference Code"),
                        custom_validate=(validators.LengthInRange(min_value=1, max_value=32),),
                    ),
                ),
            ),
        }
    )


rule_spec_hitachi_vsp_rest_alerts = CheckParameters(
    name="hitachi_vsp_rest_alerts",
    title=Title("Hitachi VSP REST SIM Alerts"),
    topic=Topic.STORAGE,
    parameter_form=_alerts_form,
    condition=HostCondition(),
)


def _drives_form() -> Dictionary:
    return Dictionary(
        elements={
            "min_healthy_spares_warn": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Minimum healthy hot-spare drives (WARN below)"),
                    help_text=Help(
                        "Report WARN on the 'Drives' summary service if fewer healthy (NML) "
                        "hot-spare drives remain than configured. Default: 0 (disabled, because "
                        "DDP / VSP One and many NVMe arrays use distributed spare capacity instead "
                        "of dedicated hot-spare drives)."
                    ),
                    prefill=DefaultValue(0),
                    custom_validate=(validators.NumberInRange(min_value=0, max_value=100),),
                ),
            ),
            "min_healthy_spares_crit": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Minimum healthy hot-spare drives (CRIT below)"),
                    help_text=Help(
                        "Report CRIT on the 'Drives' summary service if fewer healthy (NML) "
                        "hot-spare drives remain than configured. Set to 0 to disable."
                    ),
                    prefill=DefaultValue(0),
                    custom_validate=(validators.NumberInRange(min_value=0, max_value=100),),
                ),
            ),
        }
    )


rule_spec_hitachi_vsp_rest_drives = CheckParameters(
    name="hitachi_vsp_rest_drives",
    title=Title("Hitachi VSP REST Physical Drives Summary"),
    topic=Topic.STORAGE,
    parameter_form=_drives_form,
    condition=HostCondition(),
)


def _hardware_discovery_form() -> Dictionary:
    return Dictionary(
        elements={
            "discover_not_installed": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Discover 'Not Installed' / absent hardware slots"),
                    label=Label(
                        "Create services even for hardware slots reporting 'Not Installed' or 'Absent'"
                    ),
                    help_text=Help(
                        "By default, unpopulated controller, PSU, fan, backup module, and drive box "
                        "slots are skipped during discovery."
                    ),
                    prefill=DefaultValue(False),
                ),
            ),
        }
    )


rule_spec_hitachi_vsp_rest_hardware_discovery = DiscoveryParameters(
    name="hitachi_vsp_rest_hardware_discovery",
    title=Title("Hitachi VSP REST Hardware Component Discovery"),
    topic=Topic.STORAGE,
    parameter_form=_hardware_discovery_form,
)


def _drive_discovery_form() -> Dictionary:
    return Dictionary(
        elements={
            "drive_mode": DictElement(
                required=False,
                parameter_form=SingleChoice(
                    title=Title("Physical drive discovery mode"),
                    help_text=Help(
                        "Choose whether all physical drives are monitored via a single compact "
                        "'Drives' summary service (recommended) or as individual 'Drive <slot>' services."
                    ),
                    prefill=DefaultValue("summary"),
                    elements=[
                        SingleChoiceElement(
                            name="summary",
                            title=Title("Single 'Drives' summary service (recommended)"),
                        ),
                        SingleChoiceElement(
                            name="individual",
                            title=Title("One service per physical drive ('Drive <location>')"),
                        ),
                    ],
                ),
            ),
        }
    )


rule_spec_hitachi_vsp_rest_drive_discovery = DiscoveryParameters(
    name="hitachi_vsp_rest_drive_discovery",
    title=Title("Hitachi VSP REST Physical Drive Discovery"),
    topic=Topic.STORAGE,
    parameter_form=_drive_discovery_form,
)


def _port_discovery_form() -> Dictionary:
    return Dictionary(
        elements={
            "discover_ports": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Discover FC / Host Port services ('FC Port <id>')"),
                    label=Label("Create one service per discovered storage port"),
                    prefill=DefaultValue(True),
                ),
            ),
            "port_types": DictElement(
                required=False,
                parameter_form=MultipleChoice(
                    title=Title("Port types to discover"),
                    prefill=DefaultValue(["FIBRE", "ISCSI", "NVME_TCP"]),
                    elements=[
                        MultipleChoiceElement(name="FIBRE", title=Title("Fibre Channel (FIBRE)")),
                        MultipleChoiceElement(name="ISCSI", title=Title("iSCSI (ISCSI)")),
                        MultipleChoiceElement(name="NVME_TCP", title=Title("NVMe/TCP (NVME_TCP)")),
                        MultipleChoiceElement(name="FICON", title=Title("FICON (FICON)")),
                    ],
                ),
            ),
            "discover_host_logins": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Discover individual Storage Host Login services (opt-in)"),
                    label=Label(
                        "Create a dedicated 'Storage Host Login <port> <host>' service per logged-in host initiator"
                    ),
                    help_text=Help(
                        "Disabled by default. Requires the optional 'FC / Host Ports & Host Logins' "
                        "section to be enabled in the Special Agent rule. Alerts when a previously "
                        "online host WWN/initiator goes offline."
                    ),
                    prefill=DefaultValue(False),
                ),
            ),
            "discover_offline_host_logins": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Include currently offline registered host initiators"),
                    label=Label("Also create services for registered WWNs that are currently logged out"),
                    help_text=Help(
                        "By default, only initiators that are actively logged in during discovery "
                        "are monitored to avoid alerts from stale WWN registrations."
                    ),
                    prefill=DefaultValue(False),
                ),
            ),
        }
    )


rule_spec_hitachi_vsp_rest_port_discovery = DiscoveryParameters(
    name="hitachi_vsp_rest_port_discovery",
    title=Title("Hitachi VSP REST FC / Host Port & Host Login Discovery"),
    topic=Topic.STORAGE,
    parameter_form=_port_discovery_form,
)


def _ports_form() -> Dictionary:
    return Dictionary(
        elements={
            "expected_logged_in": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Expected number of logged-in host initiators"),
                    help_text=Help(
                        "Recorded automatically during service discovery when login data is available. "
                        "Set to 0 to disable login-count alerting on this port."
                    ),
                    prefill=DefaultValue(0),
                    custom_validate=(validators.NumberInRange(min_value=0, max_value=4096),),
                ),
            ),
            "state_all_logins_lost": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State when all expected host logins on a port are lost (0 online)"),
                    prefill=DefaultValue(ServiceState.WARN),
                ),
            ),
            "state_partial_login_loss": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State when active host logins drop below expected count"),
                    help_text=Help(
                        "Default: OK (only alerts when all logins on the port disappear). "
                        "Set to WARN or CRIT to alert on partial host/path loss on this port."
                    ),
                    prefill=DefaultValue(ServiceState.OK),
                ),
            ),
        }
    )


rule_spec_hitachi_vsp_rest_ports = CheckParameters(
    name="hitachi_vsp_rest_ports",
    title=Title("Hitachi VSP REST FC / Host Ports"),
    topic=Topic.STORAGE,
    parameter_form=_ports_form,
    condition=HostAndItemCondition(item_title=Title("Storage Port ID")),
)


def _host_logins_form() -> Dictionary:
    return Dictionary(
        elements={
            "state_logged_out": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("Monitoring state when host initiator is offline / logged out"),
                    prefill=DefaultValue(ServiceState.CRIT),
                ),
            ),
        }
    )


rule_spec_hitachi_vsp_rest_host_logins = CheckParameters(
    name="hitachi_vsp_rest_host_logins",
    title=Title("Hitachi VSP REST Storage Host Logins"),
    topic=Topic.STORAGE,
    parameter_form=_host_logins_form,
    condition=HostAndItemCondition(item_title=Title("Storage Host Login")),
)


def _mgmt_reachability_form() -> Dictionary:
    return Dictionary(
        elements={
            "state_unreachable": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("Monitoring state when management endpoint is unreachable via TCP"),
                    prefill=DefaultValue(ServiceState.CRIT),
                ),
            ),
        }
    )


rule_spec_hitachi_vsp_rest_mgmt_reachability = CheckParameters(
    name="hitachi_vsp_rest_mgmt_reachability",
    title=Title("Hitachi VSP REST Management Reachability"),
    topic=Topic.STORAGE,
    parameter_form=_mgmt_reachability_form,
    condition=HostAndItemCondition(item_title=Title("Management Endpoint")),
)


def _bkmfs_form() -> Dictionary:
    return Dictionary(
        elements={
            "battery_life_lower": DictElement(
                required=False,
                parameter_form=SimpleLevels(
                    title=Title("Minimum remaining battery life (%)"),
                    help_text=Help(
                        "Optional lower thresholds on the remaining battery life percentage "
                        "reported by Hitachi VSP cache backup modules (BKM-1 / BKM-01). "
                        "Disabled by default; enable to receive early replacement alerts."
                    ),
                    level_direction=LevelDirection.LOWER,
                    form_spec_template=Percentage(),
                    prefill_levels_type=DefaultValue(LevelsType.FIXED),
                    prefill_fixed_levels=DefaultValue((20.0, 10.0)),
                ),
            ),
        }
    )


rule_spec_hitachi_vsp_rest_bkmfs = CheckParameters(
    name="hitachi_vsp_rest_bkmfs",
    title=Title("Hitachi VSP REST Backup Modules / Batteries"),
    topic=Topic.STORAGE,
    parameter_form=_bkmfs_form,
    condition=HostAndItemCondition(item_title=Title("Backup Module")),
)
