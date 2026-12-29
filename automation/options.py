"""Site-specific values an administrator enters in Settings. None are shipped as defaults."""

import ipaddress
import re


class OptionError(ValueError):
    pass


def field(key, label, kind, help, default=""):
    return dict(key=key, label=label, kind=kind, help=help, default=default)


OPTIONS = {
    "branch-audit": [
        field("aaa", "AAA servers", "ips", "Addresses each device must use for login."),
        field(
            "ntp", "NTP servers", "ips", "Addresses each device must have configured."
        ),
        field(
            "snmp",
            "SNMP communities",
            "secrets",
            "Communities each device must have. Stored encrypted and never shown again.",
        ),
        field(
            "prefixes",
            "BGP prefixes",
            "prefixes",
            "Prefixes each router with BGP neighbors must know, such as 192.0.2.0/24.",
        ),
        field(
            "vlan", "VLAN to check", "vlans", "One VLAN interface to check on routers."
        ),
        field(
            "host",
            "Expected last octet",
            "octets",
            "Last octet of the primary address on that VLAN.",
        ),
    ],
    "branch-discovery": [
        field(
            "hosts",
            "Switch address range",
            "octets",
            "Last octets used by switches, such as 65-80. Leave blank to use CDP only.",
        ),
    ],
    "security-advisories": [
        field(
            "client",
            "Cisco API client ID",
            "secrets",
            "From an application at apiconsole.cisco.com with access to the PSIRT openVuln API.",
        ),
        field("secret", "Cisco API client secret", "secrets", "Stored encrypted."),
    ],
    "cutover": [
        field(
            "vlans", "User VLANs", "vlans", "VLANs the router serves after a rollback."
        ),
        field(
            "p2p",
            "SD-WAN handoff VLAN",
            "vlans",
            "Access VLAN of the port that links to the SD-WAN device.",
        ),
        field("protected", "Protected VLANs", "vlans", "VLANs that must never change."),
        field(
            "clients",
            "Clients that keep a VLAN on",
            "count",
            "A rollback also turns on any other router VLAN with more clients than this. Leave blank to change user VLANs only.",
            "5",
        ),
        field(
            "hosts",
            "Switch address range",
            "octets",
            "Last octets used by switches, such as 65-80. Finds switches that CDP does not show. Leave blank to use CDP only.",
        ),
        field(
            "keywords",
            "SD-WAN trunk keywords",
            "words",
            "Words in the description of the trunk to the SD-WAN device.",
            "SDWAN SD-WAN SD_WAN",
        ),
        field(
            "ouis",
            "SD-WAN MAC prefixes",
            "ouis",
            "First three bytes of SD-WAN device MAC addresses. Finds trunks without a clear description.",
        ),
    ],
}


def items(text):
    return list(dict.fromkeys(filter(None, re.split(r"[\s,;]+", text.strip()))))


def numbers(text, low, high):
    found = set()
    for item in items(text):
        match = re.fullmatch(r"(\d{1,4})(?:-(\d{1,4}))?", item)
        if not match:
            raise ValueError
        first, last = int(match[1]), int(match[2] or match[1])
        if not low <= first <= last <= high:
            raise ValueError
        found.update(range(first, last + 1))
    return sorted(found)


def parse(kind, text):
    if kind == "ips":
        return [str(ipaddress.IPv4Address(item)) for item in items(text)]
    if kind == "prefixes":
        return [str(ipaddress.IPv4Network(item)) for item in items(text)]
    if kind == "vlans":
        return numbers(text, 1, 4094)
    if kind == "count":
        found = numbers(text, 1, 999)
        if len(found) > 1:
            raise ValueError
        return found
    if kind == "octets":
        return numbers(text, 1, 254)
    if kind == "ouis":
        found = [re.sub(r"[^0-9a-f]", "", item.lower()) for item in items(text)]
        if any(len(item) != 6 for item in found):
            raise ValueError
        return found
    if kind == "words" and not all(
        re.fullmatch(r"[\w-]{2,40}", i) for i in items(text)
    ):
        raise ValueError
    return items(text.upper() if kind == "words" else text)


def defaults(feature):
    return {f["key"]: parse(f["kind"], f["default"]) for f in OPTIONS.get(feature, [])}


def public(feature, saved):
    values = {**defaults(feature), **saved}
    return [
        dict(
            key=f["key"],
            label=f["label"],
            help=f["help"],
            secret=f["kind"] == "secrets",
            saved=len(values[f["key"]]),
            value=(
                "" if f["kind"] == "secrets" else " ".join(map(str, values[f["key"]]))
            ),
        )
        for f in OPTIONS.get(feature, [])
    ]


def update(feature, data, saved):
    """Validated values. A blank secret keeps the saved one and `none` clears it."""
    values = {**defaults(feature), **saved}
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise OptionError("Invalid settings.")
    for f in OPTIONS.get(feature, []):
        text = data.get(f["key"])
        if text is None:
            continue
        if not isinstance(text, str) or len(text) > 10000 or "\x00" in text:
            raise OptionError(f"Check {f['label']}.")
        if f["kind"] == "secrets":
            if not text.strip():
                continue
            if text.strip().lower() == "none":
                values[f["key"]] = []
                continue
        try:
            values[f["key"]] = parse(f["kind"], text)
        except ValueError as exc:
            raise OptionError(f"Check {f['label']}.") from exc
    if feature == "branch-audit":
        if len(values["vlan"]) > 1 or len(values["host"]) > 1:
            raise OptionError("Enter one VLAN and one last octet to check.")
        if values["host"] and not values["vlan"]:
            raise OptionError("Enter the VLAN for the expected last octet.")
    if feature == "cutover":
        if not values["vlans"] or len(values["p2p"]) != 1:
            raise OptionError("Enter the user VLANs and one SD-WAN handoff VLAN.")
        if set(values["vlans"]) & {*values["p2p"], *values["protected"]}:
            raise OptionError("A protected or handoff VLAN cannot be a user VLAN.")
        if not values["keywords"] and not values["ouis"]:
            raise OptionError("Enter SD-WAN trunk keywords or MAC prefixes.")
    return values
