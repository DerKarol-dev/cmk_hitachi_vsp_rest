# Copyright (C) 2026 DerKarol
# SPDX-License-Identifier: GPL-2.0-or-later
"""Special Agent ruleset for Hitachi VSP REST API (Hardware & SIM Monitoring)."""

from __future__ import annotations

from cmk.rulesets.v1 import Help, Label, Message, Title
from cmk.rulesets.v1.form_specs import (
    BooleanChoice,
    DefaultValue,
    DictElement,
    Dictionary,
    Integer,
    MultipleChoice,
    MultipleChoiceElement,
    Password,
    SingleChoice,
    SingleChoiceElement,
    String,
    migrate_to_password,
    validators,
)
from cmk.rulesets.v1.rule_specs import SpecialAgent, Topic


def _parameter_form() -> Dictionary:
    return Dictionary(
        title=Title("Hitachi VSP (REST API — Hardware & SIMs)"),
        help_text=Help(
            "Monitors hardware health, SIM alerts (Service Information Messages), and optional "
            "FC/Host port logins & management reachability of Hitachi VSP storage systems "
            "(G350 / G370 / G700 / G900 / E590 / E790 / E990 / VSP One Block B24 / B26 / B28 "
            "via embedded REST API, as well as VSP G1000 / G1500 / F1500 / 5000 via an external "
            "Ops Center API Configuration Manager). "
            "IMPORTANT: Always restrict this rule under Conditions (e.g. Explicit hosts, "
            "a dedicated Folder, or Host tags/labels) to your Hitachi VSP hosts! "
            "Without a host condition, Checkmk will apply this special agent to all "
            "hosts in the folder and replace the standard Checkmk agent."
        ),
        elements={
            "username": DictElement(
                required=True,
                parameter_form=String(
                    title=Title("Username"),
                    help_text=Help(
                        "Read-only REST API user account on the Hitachi VSP storage system "
                        "(role 'Storage Administrator (View Only)' assigned to All Resource Groups "
                        "is sufficient on G-series, E-series, and VSP One Block)."
                    ),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "password": DictElement(
                required=True,
                parameter_form=Password(
                    title=Title("Password"),
                    help_text=Help(
                        "Password for the Hitachi VSP REST API account (supports Checkmk Password Store)."
                    ),
                    migrate=migrate_to_password,
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "protocol": DictElement(
                required=False,
                parameter_form=SingleChoice(
                    title=Title("Protocol"),
                    help_text=Help(
                        "Always use HTTPS in production. HTTP transmits credentials in plaintext "
                        "via Basic Auth and requires adjusting the TCP port below (e.g. to 80 or 23450)."
                    ),
                    prefill=DefaultValue("https"),
                    elements=[
                        SingleChoiceElement(name="https", title=Title("HTTPS (recommended)")),
                        SingleChoiceElement(name="http", title=Title("HTTP (insecure, testing only)")),
                    ],
                ),
            ),
            "port": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("TCP Port"),
                    help_text=Help(
                        "Default HTTPS port for embedded GUM / VSP One Block REST API is 443. "
                        "Use 23451 if connecting via an external Hitachi Ops Center API "
                        "Configuration Manager (e.g. for VSP G1500 / F1500 / VSP 5000)."
                    ),
                    prefill=DefaultValue(443),
                    custom_validate=(validators.NumberInRange(min_value=1, max_value=65535),),
                ),
            ),
            "verify_ssl": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("SSL certificate verification"),
                    label=Label("Verify TLS certificate of the Hitachi VSP controller"),
                    help_text=Help(
                        "Automatically trusts CAs configured in Checkmk Global Settings. "
                        "Disable only for testing with self-signed certificates."
                    ),
                    prefill=DefaultValue(True),
                ),
            ),
            "tls_min_version": DictElement(
                required=False,
                parameter_form=SingleChoice(
                    title=Title("Minimum TLS version"),
                    help_text=Help(
                        "TLS 1.2+ is enforced by default. Select 'Legacy' only when testing "
                        "older firmware or legacy TLS configurations."
                    ),
                    prefill=DefaultValue("tls12"),
                    elements=[
                        SingleChoiceElement(name="tls12", title=Title("TLS 1.2 or newer (recommended)")),
                        SingleChoiceElement(name="tls13", title=Title("TLS 1.3 only (strict)")),
                        SingleChoiceElement(
                            name="legacy",
                            title=Title("Legacy / Allow older TLS versions (testing only)"),
                        ),
                    ],
                ),
            ),
            "api_mode": DictElement(
                required=False,
                parameter_form=SingleChoice(
                    title=Title("Hitachi REST API flavor"),
                    help_text=Help(
                        "'Auto-detect' tries the classic Platform REST API (/ConfigurationManager/v1, "
                        "supported by VSP G/E-series, VSP G1500 via CM, and VSP One B20) and falls back "
                        "automatically to the VSP One Block Administrator Simple API "
                        "(/ConfigurationManager/simple/v1) if needed."
                    ),
                    prefill=DefaultValue("auto"),
                    elements=[
                        SingleChoiceElement(
                            name="auto",
                            title=Title("Auto-detect (/ConfigurationManager/v1 with VSP One /simple/v1 fallback)"),
                        ),
                        SingleChoiceElement(
                            name="classic",
                            title=Title("Classic Platform REST API (/ConfigurationManager/v1)"),
                        ),
                        SingleChoiceElement(
                            name="vsp_one_simple",
                            title=Title("VSP One Block Simple REST API (/ConfigurationManager/simple/v1)"),
                        ),
                    ],
                ),
            ),
            "address_source": DictElement(
                required=False,
                parameter_form=SingleChoice(
                    title=Title("Primary target address (CTL1 / GUM)"),
                    help_text=Help(
                        "Select whether the agent connects via the Checkmk host name/FQDN "
                        "(recommended so TLS certificate DNS SANs match) or via the host's "
                        "resolved primary IP address."
                    ),
                    prefill=DefaultValue("hostname"),
                    elements=[
                        SingleChoiceElement(
                            name="hostname",
                            title=Title("Checkmk host name / FQDN (recommended for TLS)"),
                        ),
                        SingleChoiceElement(
                            name="ip",
                            title=Title("Primary IP address of the host"),
                        ),
                    ],
                ),
            ),
            "dns_domain": DictElement(
                required=False,
                parameter_form=String(
                    title=Title("DNS domain suffix for short host names (optional)"),
                    help_text=Help(
                        "Optional domain suffix (e.g. 'corp.local') appended to short Checkmk "
                        "host names when connecting by host name."
                    ),
                    custom_validate=(
                        validators.LengthInRange(min_value=1, max_value=253),
                        validators.MatchRegex(
                            regex=r"^\.?[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$",
                            error_msg=Message(
                                "Enter a valid DNS domain suffix (e.g. 'corp.local') without spaces or protocol prefix."
                            ),
                        ),
                    ),
                ),
            ),
            "custom_host": DictElement(
                required=False,
                parameter_form=String(
                    title=Title("Primary controller hostname / IP override (CTL1, optional)"),
                    help_text=Help(
                        "Optional hostname, FQDN, or IP address for Controller 1 (CTL1 GUM) "
                        "instead of the Checkmk host name/IP."
                    ),
                    custom_validate=(
                        validators.LengthInRange(min_value=1, max_value=253),
                        validators.MatchRegex(
                            regex=r"^[A-Za-z0-9\[][A-Za-z0-9.:\-\[\]]*$",
                            error_msg=Message("Enter a valid hostname, FQDN, or IP address without spaces or URL prefixes."),
                        ),
                    ),
                ),
            ),
            "secondary_host": DictElement(
                required=False,
                parameter_form=String(
                    title=Title("Secondary controller hostname / IP for failover (CTL2, optional)"),
                    help_text=Help(
                        "Optional management IP or FQDN of Controller 2 (CTL2 GUM). "
                        "If CTL1 is unreachable, the agent automatically fails over to CTL2 "
                        "and reports the failover on the Storage System service."
                    ),
                    custom_validate=(
                        validators.LengthInRange(min_value=1, max_value=253),
                        validators.MatchRegex(
                            regex=r"^[A-Za-z0-9\[][A-Za-z0-9.:\-\[\]]*$",
                            error_msg=Message("Enter a valid hostname, FQDN, or IP address without spaces or URL prefixes."),
                        ),
                    ),
                ),
            ),
            "auto_failover": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Automatic CTL1 -> CTL2 failover via API-discovered peer IP (optional)"),
                    label=Label(
                        "Automatically remember the API-reported CTL2 IP in Checkmk's cache and fail over if CTL1 is unreachable"
                    ),
                    help_text=Help(
                        "Disabled by default. Allows a single WATO rule without static controller IPs "
                        "to automatically fail over from CTL1 to CTL2 on VSP G-series and E-series arrays "
                        "(VSP One Block arrays using a Cluster IP already handle failover natively). "
                        "Requires port 443 reachability to CTL2 (and IP SANs on CTL2 certificates when TLS verification is enabled)."
                    ),
                    prefill=DefaultValue(False),
                ),
            ),
            "storage_device_id": DictElement(
                required=False,
                parameter_form=String(
                    title=Title("Explicit Storage Device ID (optional)"),
                    help_text=Help(
                        "Leave empty to auto-discover the storageDeviceId from /objects/storages "
                        "(recommended for VSP G350 embedded GUM). Set explicitly (e.g. '882000123456') "
                        "if connecting to a shared external Configuration Manager hosting multiple arrays."
                    ),
                    custom_validate=(
                        validators.MatchRegex(
                            regex=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$",
                            error_msg=Message(
                                "Storage Device ID must start with a letter or digit and contain 1-32 alphanumeric characters, '-' or '_'."
                            ),
                        ),
                    ),
                ),
            ),
            "timeout": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("HTTP timeout per request (seconds)"),
                    prefill=DefaultValue(15),
                    custom_validate=(validators.NumberInRange(min_value=3, max_value=120),),
                ),
            ),
            "max_runtime": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Maximum total agent runtime (seconds)"),
                    help_text=Help(
                        "Global runtime budget so the agent always finishes cleanly with "
                        "DELETE /sessions before Checkmk aborts on timeout."
                    ),
                    prefill=DefaultValue(50),
                    custom_validate=(validators.NumberInRange(min_value=10, max_value=300),),
                ),
            ),
            "max_sessions": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Max concurrent REST sessions per storage"),
                    help_text=Help(
                        "Limits parallel REST sessions opened against the GUM controller (1..3)."
                    ),
                    prefill=DefaultValue(2),
                    custom_validate=(validators.NumberInRange(min_value=1, max_value=3),),
                ),
            ),
            "alert_types": DictElement(
                required=False,
                parameter_form=MultipleChoice(
                    title=Title("SIM alert locations to query"),
                    help_text=Help(
                        "Select which Hitachi VSP alert categories to poll via /alerts?type=... "
                        "(unsupported types on a given firmware are skipped automatically)."
                    ),
                    custom_validate=(
                        validators.LengthInRange(
                            min_value=1,
                            error_msg=Message("Select at least one SIM alert location to query."),
                        ),
                    ),
                    prefill=DefaultValue(["CTL1", "CTL2", "DKC", "DKU"]),
                    elements=[
                        MultipleChoiceElement(name="CTL1", title=Title("Controller 1 (CTL1)")),
                        MultipleChoiceElement(name="CTL2", title=Title("Controller 2 (CTL2)")),
                        MultipleChoiceElement(name="DKC", title=Title("Disk Controller (DKC)")),
                        MultipleChoiceElement(name="DKU", title=Title("Disk Unit / Drive Boxes (DKU)")),
                    ],
                ),
            ),
            "sections": DictElement(
                required=False,
                parameter_form=MultipleChoice(
                    title=Title("Hardware & SIM sections to fetch"),
                    help_text=Help(
                        "Select which monitoring sections the special agent collects. "
                        "FC / Host Ports & Host Logins are opt-in and disabled by default."
                    ),
                    custom_validate=(
                        validators.LengthInRange(
                            min_value=1,
                            error_msg=Message("Select at least one section to fetch."),
                        ),
                    ),
                    prefill=DefaultValue(["system", "components", "drives", "alerts"]),
                    elements=[
                        MultipleChoiceElement(name="system", title=Title("Storage System & Controller Failover")),
                        MultipleChoiceElement(
                            name="components",
                            title=Title("Hardware Components (Controllers, PSUs, Fans, Backup Modules, Drive Boxes)"),
                        ),
                        MultipleChoiceElement(name="drives", title=Title("Physical Drives")),
                        MultipleChoiceElement(name="alerts", title=Title("SIM Alerts (Service Information Messages)")),
                        MultipleChoiceElement(
                            name="ports",
                            title=Title("FC / Host Ports (optional, disabled by default)"),
                        ),
                    ],
                ),
            ),
            "fetch_port_logins": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Fetch per-port host login status (?detailInfoType=logins, optional)"),
                    label=Label(
                        "Query active host WWN / initiator logins per storage port (needed for Storage Host Login checks)"
                    ),
                    help_text=Help(
                        "Disabled by default. Only applies when the 'FC / Host Ports' section is enabled. "
                        "Note: On some VSP G-series firmwares (e.g. G350), '?detailInfoType=logins' can "
                        "take longer or time out; leave disabled if you only need port configuration/WWNs "
                        "(SFP link status is already included automatically under 'components')."
                    ),
                    prefill=DefaultValue(False),
                ),
            ),
            "check_mgmt_reachability": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Verify controller / SVP management TCP reachability (optional)"),
                    label=Label(
                        "Actively probe TCP connectivity to CTL1, CTL2, and/or SVP management IPs"
                    ),
                    help_text=Help(
                        "Disabled by default. When enabled, performs a lightweight TCP connect probe "
                        "from Checkmk to each selected management endpoint (e.g. to detect a down "
                        "CTL2 or SVP management network link before a controller failover happens). "
                        "Leave disabled if CTL IPs are on an isolated internal maintenance network."
                    ),
                    prefill=DefaultValue(False),
                ),
            ),
            "mgmt_reachability_port": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("TCP port for management reachability probe"),
                    help_text=Help(
                        "TCP port tested on CTL1 / CTL2 / SVP (default: 443 for HTTPS GUM/SVP; "
                        "22 for SSH or 23451 for external Configuration Manager)."
                    ),
                    prefill=DefaultValue(443),
                    custom_validate=(validators.NumberInRange(min_value=1, max_value=65535),),
                ),
            ),
            "mgmt_reachability_timeout": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("TCP timeout for management reachability probe (seconds)"),
                    prefill=DefaultValue(3),
                    custom_validate=(validators.NumberInRange(min_value=1, max_value=15),),
                ),
            ),
            "mgmt_reachability_targets": DictElement(
                required=False,
                parameter_form=MultipleChoice(
                    title=Title("Management endpoints to probe"),
                    help_text=Help(
                        "Select which management endpoints are probed when TCP reachability "
                        "probing is enabled."
                    ),
                    custom_validate=(
                        validators.LengthInRange(
                            min_value=1,
                            error_msg=Message("Select at least one management endpoint to probe."),
                        ),
                    ),
                    prefill=DefaultValue(["CTL1", "CTL2"]),
                    elements=[
                        MultipleChoiceElement(name="CTL1", title=Title("Controller 1 (CTL1)")),
                        MultipleChoiceElement(name="CTL2", title=Title("Controller 2 (CTL2)")),
                        MultipleChoiceElement(name="SVP", title=Title("Service Processor (SVP)")),
                    ],
                ),
            ),
        },
    )


rule_spec_hitachi_vsp_rest_special_agent = SpecialAgent(
    name="hitachi_vsp_rest",
    title=Title("Hitachi VSP REST API (Hardware & SIMs)"),
    topic=Topic.STORAGE,
    parameter_form=_parameter_form,
)
