"""Read-only audit of IOS / IOS XE branch devices. Raw command output is never saved."""

import re

from netmiko import (
    ConnectHandler,
    NetmikoAuthenticationException,
    NetmikoTimeoutException,
)
from openpyxl import Workbook
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Font

CLOCK = "show clock"
VERSION = "show version"
BOOT = ("show bootvar", "show boot")
AAA = (
    "show running-config | include ^aaa new-model|^aaa group server"
    "|^aaa authentication login|^tacacs|^radius| address ipv4| server"
)
NTP = "show ntp status"
PEERS = "show ntp associations"
TIME = "show running-config | include ^ntp server|^ntp peer|^service timestamps"
SNMP = "show running-config | include ^snmp-server community"
BGP = "show ip bgp summary"
BGP_CONFIG = "show running-config | section ^router bgp"
ALLOWED = {CLOCK, VERSION, *BOOT, AAA, NTP, PEERS, TIME, SNMP, BGP, BGP_CONFIG}

IP = r"\d{1,3}(?:\.\d{1,3}){3}"
UNREADABLE = "Not readable"
SUMMARY = [
    "Hostname",
    "IP",
    "Access",
    "Findings",
    "Version",
    "Boot check",
    "Running image",
    "Boot variable",
    "AAA login servers",
    "NTP",
    "NTP source",
    "NTP configured",
    "Log timestamps",
    "SNMP RO",
    "SNMP RW",
    "SNMP without ACL",
    "BGP established",
    "Device clock",
]
NEIGHBORS = [
    "Hostname",
    "IP",
    "Neighbor",
    "Remote AS",
    "State",
    "Prefixes received",
    "Route map in",
    "Route map out",
    "Description",
]


class Session:
    """Allowlisted show commands. Each one is followed by `show clock`."""

    def __init__(self, connection):
        self.connection = connection
        self.clock = ""

    def show(self, command):
        """Command output, or None when the device rejects it."""
        if command not in ALLOWED:
            raise ValueError("Command is outside the read-only allowlist.")
        text = self.connection.send_command(command, read_timeout=90)
        clock = self.connection.send_command(CLOCK, read_timeout=30)
        found = re.search(r"^[*.]?\d{1,2}:\d{2}:\d{2}.*$", clock, re.M)
        self.clock = found[0].strip() if found else self.clock
        rejected = re.search(
            r"^\s*%.*(?:invalid|incomplete|ambiguous|unrecognized|authoriz)"
            r"|^(?:command )?authorization failed|^permission denied",
            text,
            re.I | re.M,
        )
        return None if rejected else text


def version(text):
    match = re.search(
        r"^Cisco IOS XE Software, Version\s+(\S+)", text, re.M
    ) or re.search(r"^(?:Cisco )?IOS.*?Version\s+([^\s,]+)", text, re.M)
    image = re.search(r'^System image file is "([^"]+)"', text, re.M)
    return match[1] if match else "", image[1] if image else ""


def boot(text):
    """Boot variable for the next reload. Empty when unset, None when unrecognized."""
    current, following, section = [], [], None
    for line in text.splitlines():
        if re.search(r"boot variables? on next reload", line, re.I):
            section = following
        elif re.search(r"^\s*BOOT variable (?:does not exist|is not set)", line, re.I):
            current.append("")
        match = re.match(r"^\s*BOOT\s+(?:variable\s*=|path-list\s*:)(.*)$", line, re.I)
        if match:
            value = match[1].strip().strip('"').rstrip(";").strip()
            if value.lower() in ("(not set)", "not set", "none"):
                value = ""
            (current if section is None else section).append(value)
    values = following or current
    return " | ".join(dict.fromkeys(filter(None, values))) if values else None


def boot_check(value, image):
    if value is None:
        return UNREADABLE
    if not value:
        return "Not set"

    def name(path):
        return re.split(r"[:/]", path)[-1].lower()

    if not image:
        return UNREADABLE
    first = [re.split(r"[;,\s]", v)[0] for v in value.split(" | ")]
    return "Match" if all(name(v) == name(image) for v in first) else "Different"


def login_servers(text):
    """Server addresses used by `aaa authentication login`. Shared keys are ignored."""
    named, groups, default = {}, {}, {"tacacs+": [], "radius": []}
    login, enabled, block = [], False, None
    for raw in text.splitlines():
        line = raw.strip()
        if raw[:1].strip():
            block = None
            enabled |= line == "aaa new-model"
            if line.startswith("aaa authentication login "):
                login.append(line)
            elif match := re.match(r"aaa group server \S+ (\S+)", line):
                block = groups.setdefault(match[1], [])
            elif match := re.match(r"(tacacs|radius) server (\S+)", line):
                block = (default["tacacs+" if match[1] == "tacacs" else "radius"], match[2])
            elif match := re.match(rf"(tacacs|radius)-server host ({IP})", line):
                default["tacacs+" if match[1] == "tacacs" else "radius"].append(match[2])
        elif isinstance(block, tuple):
            if match := re.match(rf"address ipv4 ({IP})", line):
                block[0].append(match[1])
                named[block[1]] = match[1]
        elif block is not None:
            if match := re.match(rf"server(?:-private)? ({IP})", line):
                block.append(match[1])
            elif match := re.match(r"server name (\S+)", line):
                block.append("@" + match[1])
    used = []
    for line in login if enabled else []:
        for group in re.findall(r"\bgroup (\S+)", line):
            for item in default.get(group) or groups.get(group, []):
                used.append(named.get(item[1:], "") if item.startswith("@") else item)
    return list(dict.fromkeys(filter(None, used)))


def ntp(status, associations):
    selected = re.search(r"^\s*\*[~#+]?\s*(\S+)", associations or "", re.M)
    if status is None:
        return UNREADABLE, ""
    if re.search(r"clock is synchronized", status, re.I):
        reference = re.search(r"reference is ([^,\s]+)", status, re.I)
        source = selected or reference
        return "Synchronized", source[1].rstrip(".") if source else ""
    if re.search(r"clock is unsynchronized", status, re.I):
        return "Not synchronized", ""
    if re.search(r"ntp is not (?:enabled|running)", status, re.I):
        return "Not enabled", ""
    return UNREADABLE, ""


def communities(text):
    """Counts only. Community strings are credentials and must not reach a report."""
    counts = {"RO": 0, "RW": 0, "open": 0}
    for line in text.splitlines():
        match = re.match(r"^snmp-server community \S+(.*)$", line.strip())
        if not match:
            continue
        words = re.sub(r"^\s+view \S+", "", match[1]).split()
        mode = "RW" if words and words[0].upper() == "RW" else "RO"
        counts[mode] += 1
        counts["open"] += not [w for w in words if w.upper() not in ("RO", "RW")]
    return counts


def bgp(summary, config):
    if re.search(r"bgp (?:is )?not active", summary, re.I):
        return []
    header = re.search(r"^Neighbor\s+V\s+AS\s.*State/PfxRcd\s*$", summary, re.M)
    if not header:
        return [] if not summary.strip() else None
    peers, family = {}, ""
    for raw in (config or "").splitlines():
        line = raw.strip()
        if line.startswith("address-family "):
            family = line.removeprefix("address-family ")
        elif line.startswith("exit-address-family"):
            family = ""
        elif family in ("", "ipv4", "ipv4 unicast"):
            if match := re.match(r"neighbor (\S+) route-map (\S+) (in|out)$", line):
                peers.setdefault(match[1], {})[match[3]] = match[2]
            elif match := re.match(
                r"neighbor (\S+) (description|peer-group) (.+)$", line
            ):
                peers.setdefault(match[1], {})[match[2]] = match[3]
    rows = []
    for line in summary[header.end() :].splitlines():
        words = line.lstrip("* ").split()
        if len(words) < 10 or not re.fullmatch(IP, words[0]):
            continue
        state = " ".join(words[9:])
        own = peers.get(words[0], {})
        policy = {**peers.get(own.get("peer-group"), {}), **own}
        # An unreadable config must not look like a missing route map.
        empty = UNREADABLE if config is None else ""
        rows.append(
            [
                words[0],
                words[2],
                "Established" if state.isdigit() else state,
                int(state) if state.isdigit() else "",
                *(policy.get(k, empty) for k in ("in", "out", "description")),
            ]
        )
    return rows


def inspect(show):
    """(summary values without hostname, IP and access; neighbor rows)."""
    findings, unread = [], []

    def read(label, *commands):
        for command in commands:
            text = show(command)
            if text is not None:
                return text
        unread.append(label)

    release, image = version(read("version", VERSION) or "")
    boot_value = None
    for command in BOOT:
        text = show(command)
        boot_value = boot(text) if text is not None else None
        if boot_value is not None:
            break
    boot_state = boot_check(boot_value, image)
    if boot_state in ("Different", "Not set"):
        findings.append(f"Boot variable {boot_state.lower()}")

    text = read("AAA", AAA)
    servers = login_servers(text) if text is not None else None
    if servers == []:
        findings.append("Login does not use an AAA server")

    state, source = ntp(show(NTP), show(PEERS))
    if state.startswith("Not ") and state != UNREADABLE:
        findings.append(f"NTP {state.lower()}")
    text = read("NTP configuration", TIME)
    configured = re.findall(rf"^ntp (?:server|peer) .*?({IP})", text or "", re.M)
    stamps = re.search(r"^service timestamps log (.+)$", text or "", re.M)
    if text is not None and "localtime" not in (stamps[1] if stamps else ""):
        findings.append("Log timestamps are not local time")

    text = read("SNMP", SNMP)
    snmp = communities(text) if text is not None else None
    if snmp and snmp["RW"]:
        findings.append("SNMP write community")
    if snmp and snmp["open"]:
        findings.append("SNMP community without ACL")

    text = show(BGP)
    # Switches without BGP do not need the second command.
    neighbors = bgp(text, None) if text else []
    if neighbors:
        neighbors = bgp(text, show(BGP_CONFIG))
    if neighbors is None:
        unread.append("BGP")
        neighbors = []
    established = sum(row[2] == "Established" for row in neighbors)
    if established < len(neighbors):
        findings.append("BGP neighbor down")

    if not release:
        unread.append("version")
    if state == UNREADABLE:
        unread.append("NTP")
    if boot_state == UNREADABLE:
        unread.append("boot variable")
    if unread:
        findings.append("Not readable: " + ", ".join(dict.fromkeys(unread)))
    return [
        "; ".join(findings) or "None",
        release,
        boot_state,
        image,
        boot_value or "",
        UNREADABLE if servers is None else ", ".join(servers),
        state,
        source,
        ", ".join(dict.fromkeys(configured)),
        stamps[1].strip() if stamps else "",
        *([UNREADABLE] * 3 if snmp is None else (snmp["RO"], snmp["RW"], snmp["open"])),
        # Access switches often reject the command, so this alone is not a finding.
        UNREADABLE
        if text is None
        else f"{established}/{len(neighbors)}"
        if neighbors
        else "",
    ], neighbors


def connect(device):
    """(connection, access). Exception text can hold credentials, so only its type is used."""
    params = {
        "device_type": device["device_type"],
        "host": device["ip"],
        "username": device["username"],
        "password": device["password"],
        "secret": device["password"],
        "conn_timeout": 30,
        "auth_timeout": 30,
        "banner_timeout": 30,
    }
    try:
        connection = ConnectHandler(**params)
    except NetmikoAuthenticationException:
        return None, "Authentication failed"
    except NetmikoTimeoutException:
        return None, "Unreachable"
    except Exception:
        return None, "Connection failed"
    try:
        connection.enable()
    except Exception:
        # Accounts without enable can still run part of the checks.
        pass
    return connection, "OK"


def audit_device(device):
    connection, access = connect(device)
    if not connection:
        return access, None, []
    try:
        session = Session(connection)
        values, neighbors = inspect(session.show)
        return "OK", [*values, session.clock], neighbors
    except Exception:
        return "Session interrupted", None, []
    finally:
        connection.disconnect()


def add_sheet(book, title, header, rows):
    sheet = book.create_sheet(title)
    sheet.append(header)
    for row in rows:
        sheet.append(
            [ILLEGAL_CHARACTERS_RE.sub("", v) if isinstance(v, str) else v for v in row]
        )
        for cell in sheet[sheet.max_row]:
            if cell.data_type == "f":
                cell.data_type = "s"  # Device text is never a formula.
    for cell in sheet[1]:
        cell.font = Font(bold=True)
        cell_width = max(len(str(c.value or "")) for c in sheet[cell.column_letter])
        sheet.column_dimensions[cell.column_letter].width = min(60, cell_width + 2)
    sheet.freeze_panes = "B2"
    sheet.auto_filter.ref = sheet.dimensions


def run(config, out, result, map_devices, record):
    group, devices = next(iter(config["devices"].items()))
    summary, peers = [], []
    metrics = dict.fromkeys(
        ("with findings", "not on NTP", "boot mismatch", "BGP down"), 0
    )
    for device, outcome in map_devices(devices, config["workers"][group], audit_device):
        access, values, neighbors = outcome or ("Audit failed", None, [])
        label = [device["hostname"], device["ip"]]
        record(result, group, device, values is not None)
        summary.append([*label, access, *(values or [])])
        peers += [[*label, *row] for row in neighbors]
        if values:
            row = dict(zip(SUMMARY[3:], values))
            metrics["with findings"] += row["Findings"] != "None"
            metrics["not on NTP"] += row["NTP"] in ("Not synchronized", "Not enabled")
            metrics["boot mismatch"] += row["Boot check"] == "Different"
            metrics["BGP down"] += sum(peer[2] != "Established" for peer in neighbors)
    result["metrics"] = metrics
    book = Workbook()
    book.remove(book.active)
    add_sheet(book, "Summary", SUMMARY, summary)
    if peers:
        add_sheet(book, "BGP neighbors", NEIGHBORS, peers)
    book.save(out / "branch-audit.xlsx")

