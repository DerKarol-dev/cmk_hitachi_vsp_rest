"""Check and discovery parameter rulesets for Hitachi VSP REST-API plugins."""

from __future__ import annotations

from cmk.rulesets.v1 import Help, Label, Title
from cmk.rulesets.v1.form_specs import (
    BooleanChoice,
    DefaultValue,
    DictElement,
    Dictionary,
    Integer,
    List,
    ServiceState,
    SingleChoice,
    SingleChoiceElement,
    String,
    validators,
)
from cmk.rulesets.v1.rule_specs import (
    CheckParameters,
    DiscoveryParameters,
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
                        "hot-spare drives remain than configured. Set to 0 to disable (for example "
                        "on arrays without dedicated hot-spare drives)."
                    ),
                    prefill=DefaultValue(1),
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
