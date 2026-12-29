"""SD-WAN cutover: check a branch, then move it between the router and the SD-WAN device.

Rollback turns the router's user VLAN interfaces on, then shuts the SD-WAN trunk, and
never saves the configuration. Rollout does the reverse and saves it. Only `shutdown`
and `no shutdown` are ever sent, and only for interfaces in the plan an administrator
reviewed. A branch whose current state differs from that plan is left untouched.
"""

import hashlib
import json
import os
import re
import time

from openpyxl import Workbook

import audit

CONFIG = "show running-config"
LINKS = "show interfaces description"
MACS = "show mac address-table dynamic"
CDP = "show cdp neighbors detail"
ALLOWED = {CONFIG, LINKS, MACS, CDP, audit.CLOCK}
MODES = ("rollback", "rollout")
PHYSICAL = re.compile(
    r"(?:Fast|Gigabit|TenGigabit|TwoGigabit|FiveGigabit|TwentyFiveGig|FortyGigabit"
    r"|HundredGig|App)?\w*Ethernet[\d/]+$|(?:TwentyFiveGigE|HundredGigE|FiftyGigE)[\d/]+$",
    re.I,
)
WAN = re.compile(r"(?<![A-Z])(MPLS|INET|INTERNET|LOOPBACK)(?![A-Z])")
CHECK_MINUTES = 60
LINK_SECONDS = 30
REMEMBER_DAYS = 30


def enabled():
    return os.getenv("AUTOMATION_CUTOVER", "").strip().lower() == "enabled"


def key(name):
    """One spelling for full and abbreviated interface names."""
    match = re.match(r"([A-Za-z-]+)\s*([\d/.]+)", name)
    return (match[1][:2] + match[2]).lower() if match else name.lower()


def vlan_list(text):
    found = set()
    for part in re.findall(r"\d+(?:-\d+)?", text):
        first, _, last = part.partition("-")
        found.update(range(int(first), int(last or first) + 1))
    return found


def interfaces(text):
    found = {}
    for block in re.split(r"^(?=interface )", text, flags=re.M):
        name = re.match(r"interface (\S+)", block)
        if not name:
            continue
        # Drop whatever follows the last interface in the configuration.
        block = re.match(r".*(?:\n .*)*", block)[0]

        def value(pattern, default=""):
            match = re.search(rf"^ {pattern}\s*$", block, re.M | re.I)
            return match[1].strip() if match else default

        svi = re.fullmatch(r"(?:vlan|bdi)(\d+)", name[1], re.I)
        tag = value(r"encapsulation dot1q (\d+)(?: .*)?")
        allowed = re.findall(
            r"^ switchport trunk allowed vlan (?:add )?([\d,-]+|none)\s*$", block, re.M
        )
        found[name[1]] = {
            "name": name[1],
            "description": value(r"description (.*)"),
            "shut": bool(re.search(r"^ shutdown\s*$", block, re.M)),
            "vlan": int(svi[1] if svi else tag) if svi or tag else 0,
            "addresses": re.findall(rf"^ ip address ({audit.IP}) ", block, re.M),
            "trunk": bool(re.search(r"^ switchport mode trunk\s*$", block, re.M)),
            "access": int(value(r"switchport access vlan (\d+)", "0")),
            "native": int(value(r"switchport trunk native vlan (\d+)", "0")),
            # None means the default, where a trunk carries every VLAN.
            "allowed": sorted(vlan_list(",".join(allowed))) if allowed else None,
        }
    return found


def links(text):
    """{interface key: up, shut or down} from `show interfaces description`."""
    found = {}
    for name, status, protocol in re.findall(
        r"^(\S+)\s+(admin down|up|down)\s+(up|down)\b", text, re.M
    ):
        found[key(name)] = (
            "shut"
            if status == "admin down"
            else "up" if status == protocol == "up" else "down"
        )
    return found


def macs(text):
    """{interface key: addresses} for dynamic entries."""
    found = {}
    for mac, port in re.findall(
        r"^[ *]*\d+\s+([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\s+dynamic\s+.*?(\S+)\s*$",
        text,
        re.M | re.I,
    ):
        found.setdefault(key(port), set()).add(mac.replace(".", "").lower())
    return found


def remembered(port, saved, owners):
    """A trunk found by MAC address earlier. A shut port no longer shows addresses."""
    return (
        port["shut"]
        and saved
        and time.time() - saved["time"] < REMEMBER_DAYS * 86400
        and saved["owner"] in owners
        and all(saved[k] == port[k] for k in ("description", "native", "allowed"))
    )


def find_trunks(ports, addresses, neighbors, options, listed, known):
    """(SD-WAN trunks, reasons a trunk needs a manual check).

    `neighbors` maps interface keys to the CDP address behind them. `known` holds the
    trunks of this device that were identified by MAC address and is updated here.
    """
    words = "|".join(map(re.escape, options["keywords"]))
    named = re.compile(rf"(?<![A-Z])(?:{words})(?![A-Z])") if words else None
    untouchable = {*options["p2p"], *options["protected"]}
    handoff = [
        p["name"]
        for p in ports.values()
        if not p["trunk"] and p["access"] in options["p2p"]
    ]
    # The SD-WAN device behind the handoff port, when exactly one is seen there.
    owners = set()
    for name in handoff:
        seen = {mac[:10] for mac in addresses.get(key(name), set())}
        if len(seen) == 1:
            owners |= seen
    trunks, review = [], []
    for port in ports.values():
        if not port["trunk"] or not PHYSICAL.match(port["name"]):
            continue
        text = port["description"].upper()
        behind = addresses.get(key(port["name"]), set())
        by_name = bool(named and named.search(text))
        by_mac = bool(behind) and all(
            mac[:6] in options["ouis"] and mac[:10] in owners for mac in behind
        )
        if by_mac:
            known[port["name"]] = {
                "owner": min(behind)[:10],
                "time": time.time(),
                **{k: port[k] for k in ("description", "native", "allowed")},
            }
        elif not by_name:
            by_mac = remembered(port, known.get(port["name"]), owners)
        if not by_name and not by_mac:
            continue
        neighbor = neighbors.get(key(port["name"]))
        reason = ""
        if neighbor in listed or (neighbor is not None and not by_name):
            reason = "another Cisco device is connected"
        elif port["native"] in untouchable or (
            port["allowed"] is not None and set(port["allowed"]) <= untouchable
        ):
            reason = "it carries only protected or handoff VLANs"
        elif WAN.search(text) and not by_mac:
            reason = "its description also names a WAN circuit"
        elif re.search(r"(?<![A-Z])P2P(?![A-Z])", text) and not handoff:
            reason = "it may carry the SD-WAN handoff"
        if reason:
            review.append(f"Trunk {port['name']} needs a manual check: {reason}")
        else:
            trunks.append(port)
    return trunks, review


def blank(device, access):
    return {
        **{k: device[k] for k in ("ip", "role", "hostname")},
        **{k: [] for k in ("vlans", "trunks", "notes", "neighbors")},
        "access": access,
        "clock": "",
    }


def read_device(device, options, listed, known, connection=None):
    """Current state of one device. The caller owns a connection it passes in."""
    state = blank(device, "OK")
    own = connection is None
    if own:
        connection, state["access"] = audit.connect(device)
        if not connection:
            return state
    try:
        session = audit.Session(connection, ALLOWED)
        state["hostname"] = connection.find_prompt().strip().rstrip("#>")
        ports = interfaces(session.show(CONFIG) or "")
        status = links(session.show(LINKS) or "")
        if not ports or not status:
            state["access"] = "Configuration not readable"
            return state
        neighbors = {}
        for block in re.split(r"^-{5,}\s*$", session.show(CDP) or "", flags=re.M):
            port = re.search(r"^Interface: ([^,\s]+)", block, re.M)
            address = re.search(rf"IP(?:v4)? address:\s*({audit.IP})", block, re.I)
            if port:
                neighbors[key(port[1])] = address[1] if address else ""
            if address and re.search(r"Capabilities:.*Switch", block):
                state["neighbors"].append(address[1])
        trunks, review = find_trunks(
            ports,
            macs(session.show(MACS) or ""),
            neighbors,
            options,
            listed,
            known.setdefault(device["ip"], {}),
        )
        state["notes"] = review
        state["trunks"] = [
            {
                "name": t["name"],
                "description": t["description"],
                "native": t["native"],
                "allowed": t["allowed"],
                "state": status.get(key(t["name"]), "shut" if t["shut"] else "down"),
            }
            for t in trunks
        ]
        if device["role"] == "router":
            for port in ports.values():
                if not port["vlan"] or not port["addresses"]:
                    continue
                if port["vlan"] in (*options["protected"], *options["p2p"]):
                    continue
                if port["vlan"] in options["vlans"]:
                    if device["ip"] in port["addresses"]:
                        state["notes"].append(
                            f"{port['name']} holds the management address and stays unchanged"
                        )
                    else:
                        state["vlans"].append(
                            {
                                "name": port["name"],
                                "vlan": port["vlan"],
                                "state": "shut" if port["shut"] else "on",
                            }
                        )
                elif port["shut"]:
                    state["notes"].append(
                        f"{port['name']} is shut and is not in the user VLANs"
                    )
        state["clock"] = session.clock
    except Exception:
        # Library errors can include device output or credentials.
        state["access"] = "Session interrupted"
    finally:
        if own:
            connection.disconnect()
    return state


def assess(site, states, listed):
    """One branch with its position, blocking reasons and both plans."""
    blocked, notes = [], []
    routers = [s for s in states if s["role"] == "router"]
    if len(routers) != 1:
        blocked.append("List exactly one router for this site")
    for state in states:
        label = f"{state['hostname']} ({state['ip']})"
        if state["access"] != "OK":
            blocked.append(f"{label}: {state['access']}")
        notes += [f"{label}: {note}" for note in state["notes"]]
        blocked += [
            f"{label}: neighbor switch {ip} is not in the inventory"
            for ip in state["neighbors"]
            if ip not in listed
        ]
    vlans = [
        {**v, "ip": s["ip"], "device": s["hostname"]}
        for s in routers
        for v in s["vlans"]
    ]
    trunks = [
        {**t, "ip": s["ip"], "device": s["hostname"]}
        for s in states
        for t in s["trunks"]
    ]
    up = [t for t in trunks if t["state"] == "up"]
    used = up or [t for t in trunks if t["state"] == "shut"]
    if not vlans:
        blocked.append("No user VLAN interface with an address on the router")
    if not trunks:
        blocked.append("No SD-WAN trunk found")
    elif not used:
        blocked.append("The SD-WAN trunk link is down. Check the cable first")
    elif len(used) > 1:
        blocked.append(
            "More than one possible SD-WAN trunk: "
            + ", ".join(f"{t['device']} {t['name']}" for t in used)
        )
    notes += [
        f"{t['device']} ({t['ip']}): {t['name']} is not in use ({t['state']})"
        for t in trunks
        if t not in used
    ]
    position = "Unknown"
    if vlans and len(used) == 1:
        on = {v["state"] for v in vlans}
        if on == {"shut"} and used[0]["state"] == "up":
            position = "SD-WAN"
        elif on == {"on"} and used[0]["state"] == "shut":
            position = "Router"
        else:
            position = "Mixed"

    def step(item, command):
        return {k: item[k] for k in ("ip", "device", "name")} | {"command": command}

    plans = {"rollback": [], "rollout": []}
    if not blocked:
        trunk = used[0]
        plans["rollback"] = [
            step(v, "no shutdown") for v in vlans if v["state"] == "shut"
        ] + [step(trunk, "shutdown") for _ in range(trunk["state"] == "up")]
        plans["rollout"] = [
            step(trunk, "no shutdown") for _ in range(trunk["state"] == "shut")
        ] + [step(v, "shutdown") for v in vlans if v["state"] == "on"]
    # The digest covers everything an execution relies on, not only its steps.
    basis = json.dumps([vlans, trunks, sorted(s["ip"] for s in states)], sort_keys=True)
    return {
        "site": site,
        "position": position,
        "ready": not blocked,
        "blocked": blocked,
        "notes": notes,
        "devices": [
            {k: s[k] for k in ("ip", "role", "hostname", "access", "clock")}
            for s in states
        ],
        "vlans": vlans,
        "trunks": trunks,
        "plans": plans,
        "digest": hashlib.sha256(basis.encode()).hexdigest()[:16],
    }


def sites(devices):
    found = {}
    for device in devices:
        found.setdefault(device["site"], []).append(device)
    return found


def approve(check, body, now):
    """Validate an execution request against the check it was reviewed on."""
    if not enabled():
        raise ValueError(
            "Cutover execution is off. Set AUTOMATION_CUTOVER=enabled on the worker."
        )
    result = json.loads(check["result"]) if check else {}
    if not check or check["id"] != body.get("check") or "branches" not in result:
        raise ValueError("Run a new check first. Only the latest check can be used.")
    if result.get("mode") != "check" or check["status"] not in ("success", "partial"):
        raise ValueError("Run a new check first. The last run was not a check.")
    if now - check["finished"] > CHECK_MINUTES * 60:
        raise ValueError(
            f"This check is more than {CHECK_MINUTES} minutes old. Run a new check."
        )
    mode, chosen = body.get("mode"), body.get("sites")
    if mode not in MODES or not isinstance(chosen, dict) or not chosen:
        raise ValueError("Choose a direction and at least one branch.")
    ready = {
        b["site"]: b["digest"]
        for b in result["branches"]
        if b["ready"] and b["plans"][mode]
    }
    if any(ready.get(site) != digest for site, digest in chosen.items()):
        raise ValueError("A chosen branch is not ready or its plan has changed.")
    if body.get("reviewed") is not True or body.get("confirmation") != (
        f"{mode.upper()} {len(chosen)}"
    ):
        raise ValueError("Review the plan and type the confirmation exactly.")
    return {"mode": mode, "sites": chosen}


def wait_for_link(session, name):
    deadline = time.monotonic() + LINK_SECONDS
    while True:
        if links(session.show(LINKS) or "").get(key(name)) == "up":
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(3)


def apply(connection, session, steps, mode, trunks):
    """Send one device's steps in order and confirm each one before the next."""
    for step in steps:
        if step["command"] not in ("shutdown", "no shutdown"):
            raise ValueError("Only shutdown and no shutdown are allowed.")
        connection.send_config_set(
            ["interface " + step["name"], step["command"]], read_timeout=60
        )
        session.show(audit.CLOCK)
        port = interfaces(session.show(CONFIG) or "").get(step["name"])
        if not port or port["shut"] != (step["command"] == "shutdown"):
            return f"{step['name']} did not change"
        if step["command"] == "no shutdown" and step["name"] in trunks:
            if not wait_for_link(session, step["name"]):
                return f"{step['name']} is on but its link is not up"
    if mode == "rollout":
        connection.save_config()
        session.show(audit.CLOCK)
    return ""


def execute_site(site, devices, request, options, listed, known):
    """(branch, step rows). Every device is read again before the first change."""
    mode, connections = request["mode"], {}
    try:
        states = []
        for device in devices:
            connection, access = audit.connect(device)
            if connection:
                connections[device["ip"]] = connection
                states.append(read_device(device, options, listed, known, connection))
            else:
                states.append(blank(device, access))
        branch = assess(site, states, listed)
        steps = [{**s, "status": "Not run"} for s in branch["plans"][mode]]
        branch["steps"] = steps
        if branch["digest"] != request["sites"][site] or not branch["ready"]:
            branch["outcome"] = (
                "Not changed. The branch no longer matches the reviewed check"
            )
            return branch
        trunks = {t["name"] for t in branch["trunks"]}
        groups = []
        for step in steps:
            if not groups or groups[-1][0]["ip"] != step["ip"]:
                groups.append([])
            groups[-1].append(step)
        for group in groups:
            connection = connections[group[0]["ip"]]
            session = audit.Session(connection, ALLOWED)
            for step in group:
                step["status"] = "Sent, result unknown"
            try:
                error = apply(connection, session, group, mode, trunks)
            except Exception as exc:
                error = f"Session interrupted ({type(exc).__name__})"
            after = {}
            try:
                after = interfaces(session.show(CONFIG) or "")
            except Exception:
                pass
            for step in group:
                port = after.get(step["name"])
                if port:
                    done = port["shut"] == (step["command"] == "shutdown")
                    step["status"] = "Done" if done else "Not applied"
                step["clock"] = session.clock
            if error:
                branch["outcome"] = (
                    f"Stopped at {group[0]['device']}: {error}. Check the branch now"
                )
                return branch
        branch["outcome"] = "Completed" + (
            " and saved" if mode == "rollout" else ", not saved to startup-config"
        )
        return branch
    finally:
        for connection in connections.values():
            try:
                connection.disconnect()
            except Exception:
                pass


def run(config, out, result, map_devices, record, request=None):
    options = config["options"]
    devices = config["devices"]["Devices"]
    listed = {d["ip"] for d in devices}
    workers = config["workers"]["Devices"]
    grouped = sites(devices)
    result["mode"] = request["mode"] if request else "check"
    saved = out.parent / "trunks.json"
    try:
        known = json.loads(saved.read_text(encoding="utf8"))
    except (OSError, ValueError):
        known = {}
    if request:
        chosen = [
            {"site": site, "ip": "", "devices": grouped.get(site, [])}
            for site in request["sites"]
        ]
        branches = []
        for item, branch in map_devices(
            chosen,
            workers,
            lambda c: execute_site(
                c["site"], c["devices"], request, options, listed, known
            ),
        ):
            if branch is None:
                branch = {
                    **assess(item["site"], [], listed),
                    "steps": [],
                    "outcome": "Stopped unexpectedly. Check the branch now",
                }
            record(result, "Branches", item, branch["outcome"].startswith("Completed"))
            branches.append(branch)
        steps = [s for b in branches for s in b["steps"]]
        result["metrics"] = {
            "steps done": sum(s["status"] == "Done" for s in steps),
            "steps not done": sum(s["status"] != "Done" for s in steps),
        }
    else:
        states = {}
        for device, state in map_devices(
            devices, workers, lambda d: read_device(d, options, listed, known)
        ):
            state = state or blank(device, "Check failed")
            record(result, "Devices", device, state["access"] == "OK")
            states[device["ip"]] = state
        branches = [
            assess(site, [states[d["ip"]] for d in members], listed)
            for site, members in grouped.items()
        ]
        result["metrics"] = {
            "branches ready": sum(b["ready"] for b in branches),
            "on SD-WAN": sum(b["position"] == "SD-WAN" for b in branches),
            "on router": sum(b["position"] == "Router" for b in branches),
        }
    result["branches"] = branches
    if request:
        result["requestedBy"] = request["by"]
    saved.write_text(json.dumps(known), encoding="utf8")
    book = Workbook()
    book.remove(book.active)
    audit.add_sheet(
        book,
        "Branches",
        ["Site", "Position at check", "Ready", "Outcome", "Blocked by", "Notes"],
        [
            [
                b["site"],
                b["position"],
                "Yes" if b["ready"] else "No",
                b.get("outcome", "Checked, nothing changed"),
                "; ".join(b["blocked"]),
                "; ".join(b["notes"]),
            ]
            for b in branches
        ],
    )
    audit.add_sheet(
        book,
        "Interfaces",
        ["Site", "Device", "IP", "Interface", "Use", "State", "Description"],
        [
            [
                b["site"],
                i["device"],
                i["ip"],
                i["name"],
                f"VLAN {i['vlan']}" if "vlan" in i else "SD-WAN trunk",
                i["state"],
                i.get("description", ""),
            ]
            for b in branches
            for i in [*b["vlans"], *b["trunks"]]
        ],
    )
    audit.add_sheet(
        book,
        "Steps",
        ["Site", "Direction", "Order", "Device", "IP", "Interface", "Command", "Status"]
        + ["Device clock"],
        [
            [
                b["site"],
                mode,
                order,
                s["device"],
                s["ip"],
                s["name"],
                s["command"],
                s.get("status", "Planned"),
                s.get("clock", ""),
            ]
            for b in branches
            for mode, steps in (
                [(result["mode"], b["steps"])] if request else b["plans"].items()
            )
            for order, s in enumerate(steps, 1)
        ],
    )
    book.save(out / "cutover.xlsx")
