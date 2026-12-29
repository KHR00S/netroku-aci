"""Cutover tests with simulated devices that keep state. Addresses use documentation ranges."""

import json
import re
import time

import pytest

import audit
import collectors
import cutover
import options
import service
import settings

ROUTER = """hostname RT-EAST
interface GigabitEthernet0/0/0
 description MPLS circuit
 ip address 203.0.113.2 255.255.255.252
interface Vlan30
 ip address 192.0.2.1 255.255.255.224
 shutdown
interface Vlan32
 ip address 192.0.2.33 255.255.255.224
 shutdown
interface Vlan33
 ip address 192.0.2.78 255.255.255.240
 shutdown
interface Vlan50
 ip address 192.0.2.129 255.255.255.224
 shutdown
router bgp 65001
 shutdown
"""
SWITCH = """hostname SW-EAST-1
interface GigabitEthernet1/0/1
 description P2P SDWAN
 switchport access vlan 40
 switchport mode access
interface GigabitEthernet1/0/2
 description TRUNK SDWAN
 switchport mode trunk
interface GigabitEthernet1/0/3
 description TRUNK ROUTER
 switchport mode trunk
line con 0
"""
OPTIONS = options.update(
    "cutover",
    {"vlans": "30,32", "p2p": "40", "protected": "33", "ouis": "00:00:5e"},
    {},
)


class Device:
    def __init__(self, name, config, dead=(), macs="", cdp=""):
        self.name, self.config, self.dead = name, config, dead
        self.replies = {cutover.MACS: macs, cutover.CDP: cdp}
        self.sent, self.saved, self.fail = [], False, False

    def find_prompt(self):
        return self.name + "#"

    def send_command(self, command, **_):
        self.sent.append(command)
        if command == audit.CLOCK:
            return "10:15:30.123 UTC Mon Jan 5 2026"
        if command == cutover.CONFIG:
            return self.config
        if command == cutover.LINKS:
            rows = [
                "Interface                      Status         Protocol Description"
            ]
            for name, port in cutover.interfaces(self.config).items():
                status = "admin down" if port["shut"] else "up"
                protocol = "down" if port["shut"] or name in self.dead else "up"
                rows.append(
                    f"{name[:2]}{re.search(r'[0-9].*', name)[0]}   {status}   {protocol}"
                )
            return "\n".join(rows)
        return self.replies.get(command, "")

    def send_config_set(self, commands, **_):
        self.sent.append(tuple(commands))
        if self.fail:
            raise OSError("socket closed, password example-secret")
        name, command = commands[0].removeprefix("interface "), commands[1]
        body = re.search(
            rf"^interface {re.escape(name)}\n(?: .*\n)*", self.config, re.M
        )[0]
        new = body.replace(" shutdown\n", "") + (
            " shutdown\n" if command == "shutdown" else ""
        )
        self.config = self.config.replace(body, new)

    def save_config(self):
        self.saved = True

    def changes(self):
        return [s for s in self.sent if isinstance(s, tuple)]

    def enable(self):
        pass

    def disconnect(self):
        pass


@pytest.fixture
def lab(tmp_path, monkeypatch):
    devices = {
        "192.0.2.65": Device("RT-EAST", ROUTER),
        "192.0.2.66": Device("SW-EAST-1", SWITCH),
    }

    def connect(**params):
        if params["host"] not in devices:
            raise audit.NetmikoTimeoutException("password in message")
        return devices[params["host"]]

    monkeypatch.setattr(audit, "ConnectHandler", connect)
    monkeypatch.setattr(cutover, "LINK_SECONDS", 0)
    monkeypatch.setattr(cutover.time, "sleep", lambda _: None)
    monkeypatch.setenv("AUTOMATION_CUTOVER", "enabled")
    line = "East;{};{};192.0.2.{};cisco_xe;user;example-secret\n"
    config = {
        "devices": {
            "Devices": settings.inventory(
                "cutover",
                "Devices",
                line.format("Router", "RT-EAST", 65)
                + line.format("switch", "SW-EAST-1", 66),
            )
        },
        "workers": {"Devices": 2},
        "options": OPTIONS,
        "webex": "off",
    }
    count = iter(range(100))

    def run(mode=None):
        """A check, or a fresh check followed by an execution of its plan."""
        check = collectors.execute("cutover", config, tmp_path / str(next(count)))
        if not mode:
            return check["branches"][0]
        body = {
            "check": "1",
            "mode": mode,
            "sites": {"East": check["branches"][0]["digest"]},
            "reviewed": True,
            "confirmation": mode.upper() + " 1",
        }
        row = dict(
            id="1", status="success", finished=time.time(), result=json.dumps(check)
        )
        change = {**cutover.approve(row, body, time.time()), "by": "admin"}
        result = collectors.execute(
            "cutover", config, tmp_path / str(next(count)), None, change
        )
        assert "example-secret" not in json.dumps(result)
        return result["branches"][0]

    run.config = config
    return devices, run


def test_check_never_changes_a_device(lab):
    devices, run = lab
    branch = run()
    assert branch["ready"] and branch["position"] == "SD-WAN"
    assert [(s["name"], s["command"]) for s in branch["plans"]["rollback"]] == [
        ("Vlan30", "no shutdown"),
        ("Vlan32", "no shutdown"),
        ("GigabitEthernet1/0/2", "shutdown"),
    ]
    assert branch["plans"]["rollout"] == []
    for device in devices.values():
        assert device.changes() == [] and not device.saved
        assert device.sent[1::2] == [audit.CLOCK] * (len(device.sent) // 2)


def test_rollback_and_rollout(lab):
    devices, run = lab
    router, switch = devices.values()
    branch = run("rollback")
    assert branch["outcome"] == "Completed, not saved to startup-config"
    assert {s["status"] for s in branch["steps"]} == {"Done"}
    assert not router.saved and not switch.saved
    assert run()["position"] == "Router"
    branch = run("rollout")
    assert branch["steps"][0]["name"] == "GigabitEthernet1/0/2"
    assert branch["outcome"] == "Completed and saved"
    assert router.saved and switch.saved
    assert run()["position"] == "SD-WAN"
    touched = {c[0] for d in (router, switch) for c in d.changes()}
    assert touched == {
        "interface Vlan30",
        "interface Vlan32",
        "interface GigabitEthernet1/0/2",
    }
    # Every change is followed by `show clock`.
    for i, sent in enumerate(router.sent):
        if isinstance(sent, tuple):
            assert router.sent[i + 1] == audit.CLOCK


def test_failures_stop_the_branch(lab):
    devices, run = lab
    router, switch = devices.values()
    router.fail = True
    branch = run("rollback")
    assert branch["outcome"].startswith("Stopped at RT-EAST")
    assert switch.changes() == []  # The SD-WAN path stays up.
    assert branch["steps"][-1]["status"] == "Not run"

    router.fail = False
    assert run("rollback")["outcome"].startswith("Completed")
    switch.dead = ("GigabitEthernet1/0/2",)
    before = len(router.changes())
    branch = run("rollout")
    assert "its link is not up" in branch["outcome"]
    assert len(router.changes()) == before and not switch.saved


def test_changed_branch_is_left_untouched(lab, tmp_path, monkeypatch):
    devices, run = lab
    router, switch = devices.values()
    original = cutover.approve

    def approve(*args):
        change = original(*args)
        router.config = router.config.replace(
            "interface Vlan30\n ip address 192.0.2.1 255.255.255.224\n shutdown\n",
            "interface Vlan30\n ip address 192.0.2.1 255.255.255.224\n",
        )
        return change

    monkeypatch.setattr(cutover, "approve", approve)
    assert run("rollback")["outcome"].startswith("Not changed")
    assert router.changes() == switch.changes() == []


def test_unclear_branches_are_blocked(lab):
    devices, run = lab
    router, switch = devices.values()
    good = switch.config
    changes = "is shut and has too few clients"
    assert any("Vlan50 " + changes in note for note in run()["notes"])

    def blocked(config=good, **replies):
        switch.config = config
        switch.replies = {cutover.MACS: "", cutover.CDP: "", **replies}
        branch = run()
        assert not branch["ready"] and branch["plans"] == {
            "rollback": [],
            "rollout": [],
        }
        return " ".join(branch["blocked"] + branch["notes"])

    two = good.replace("TRUNK ROUTER", "SDWAN SPARE")
    assert "More than one" in blocked(two)
    assert "names a WAN" in blocked(good.replace("TRUNK SDWAN", "SDWAN INET"))
    handoff = good.replace(
        "TRUNK SDWAN\n", "TRUNK SDWAN\n switchport trunk allowed vlan 33,40\n"
    )
    assert "only protected" in blocked(handoff)
    neighbor = (
        "-----\nDevice ID: X\nEntry address(es):\n  IP address: {}\n"
        "Platform: cisco X,  Capabilities: Router Switch IGMP\n"
        "Interface: GigabitEthernet1/0/2,  Port ID (outgoing port): Gi0/1/0\n"
    )
    assert "another Cisco device" in blocked(
        **{cutover.CDP: neighbor.format("192.0.2.65")}
    )
    # A neighbor switch that cannot be read could hold another trunk.
    assert "192.0.2.67): Unreachable" in blocked(
        **{cutover.CDP: neighbor.format("192.0.2.67")}
    )
    del devices["192.0.2.66"]
    assert "Unreachable" in " ".join(run()["blocked"])


MAC = " {}  0000.5e00.53{:02x}  DYNAMIC  {}\n"


def test_switches_are_found_from_the_router(lab):
    devices, run = lab
    router, switch = devices.values()
    listed = run.config["devices"]["Devices"]
    listed[:] = listed[:1]
    run.config["options"]["hosts"] = [66, 67, 68, 70]
    arp = "Internet  192.0.2.{}   {}   0000.5e00.5301  ARPA   Vlan1\n"
    router.replies[cutover.ARP] = (
        arp.format(65, "-") + arp.format(66, 5) + arp.format(70, 1) + arp.format(90, 1)
    )
    # A second switch behind the first one, seen there only.
    devices["192.0.2.67"] = Device("SW-EAST-2", SWITCH.split("interface")[0] + PORT)
    switch.replies[cutover.CDP] = (
        "-----\nDevice ID: SW-EAST-2\n  IP address: 192.0.2.67\n"
        "Platform: cisco X,  Capabilities: Switch IGMP\n"
        "Interface: GigabitEthernet1/0/5,  Port ID (outgoing port): Gi1/0/1\n"
    )
    branch = run()
    assert branch["ready"], branch["blocked"]
    assert [(d["ip"], d["found"]) for d in branch["devices"]] == [
        ("192.0.2.65", ""),
        ("192.0.2.66", "ARP"),
        ("192.0.2.67", "CDP"),
    ]
    assert "192.0.2.70 was skipped: Unreachable" in branch["notes"]
    assert not any("192.0.2.90" in note for note in branch["notes"])
    assert run("rollback")["outcome"].startswith("Completed")
    assert switch.changes() == [("interface GigabitEthernet1/0/2", "shutdown")]
    # The new switch cannot be read any more, so the reviewed plan no longer holds.
    assert run()["ready"]
    del devices["192.0.2.67"]
    assert not run()["ready"]


PORT = """interface GigabitEthernet1/0/1
 switchport mode trunk
line con 0
"""


def test_a_second_address_of_a_switch_is_not_another_switch(lab):
    devices, run = lab
    router, switch = devices.values()
    run.config["options"]["hosts"] = [66, 67]
    switch.config = switch.config.replace(
        "line con 0",
        "interface Vlan1\n ip address 192.0.2.66 255.255.255.0\n"
        "interface Vlan9\n ip address 192.0.2.67 255.255.255.0\nline con 0",
    )
    devices["192.0.2.67"] = switch
    router.replies[cutover.ARP] = "Internet  192.0.2.67  5  0000.5e00.5301  ARPA\n"
    branch = run()
    assert branch["ready"] and len(branch["devices"]) == 2


def test_ports_are_scanned_when_the_router_shows_nothing(lab, monkeypatch):
    _, run = lab
    listed = run.config["devices"]["Devices"]
    listed[:] = listed[:1]
    run.config["options"]["hosts"] = [66, 68]
    monkeypatch.setattr(cutover, "port_open", lambda ip: ip.endswith(".66"))
    branch = run()
    assert branch["ready"] and branch["devices"][1]["found"] == "scan"


def test_vlans_with_clients_follow_the_rollback(lab):
    devices, run = lab
    router, switch = devices.values()
    names = lambda plan: [s["name"] for s in plan]  # noqa: E731
    busy = "".join(MAC.format(50, n, f"Gi1/0/{n + 10}") for n in range(6))
    busy += "".join(MAC.format(33, n + 32, "Gi1/0/20") for n in range(9))
    trunk = "".join(MAC.format(51, n + 64, "Gi1/0/3") for n in range(9))
    switch.replies[cutover.MACS] = busy.split("\n", 1)[1] + trunk
    assert "Vlan50" not in names(run()["plans"]["rollback"])  # Five is not enough.
    switch.replies[cutover.MACS] = busy + trunk
    plan = run()["plans"]["rollback"]
    assert names(plan) == ["Vlan30", "Vlan32", "Vlan50", "GigabitEthernet1/0/2"]
    assert plan[2]["reason"] == "6 clients"
    switch.replies[cutover.MACS] = ""  # Remembered from the earlier check.
    assert run("rollback")["outcome"].startswith("Completed")
    assert ("interface Vlan50", "no shutdown") in router.changes()
    plan = run()["plans"]["rollout"]
    assert names(plan) == ["GigabitEthernet1/0/2", "Vlan30", "Vlan32", "Vlan50"]
    assert run("rollout")["outcome"] == "Completed and saved"
    assert router.changes()[-1] == ("interface Vlan50", "shutdown")
    # Turned on by hand, so a rollout leaves it alone.
    router.config = router.config.replace(
        "interface Vlan50\n ip address 192.0.2.129 255.255.255.224\n shutdown",
        "interface Vlan50\n ip address 192.0.2.129 255.255.255.224",
    )
    branch = run("rollback")
    assert "Vlan50" not in names(branch["steps"])
    assert "Vlan50" not in names(run()["plans"]["rollout"])
    assert not any("Vlan33" in c[0] for c in router.changes())


def test_last_rollback_tells_shut_trunks_apart(lab):
    devices, run = lab
    switch = devices["192.0.2.66"]
    assert run("rollback")["outcome"].startswith("Completed")
    switch.config = switch.config.replace(
        "TRUNK ROUTER\n switchport mode trunk\n",
        "SDWAN SPARE\n switchport mode trunk\n shutdown\n",
    )
    branch = run()
    assert branch["ready"]
    assert branch["plans"]["rollout"][0]["name"] == "GigabitEthernet1/0/2"


def test_trunk_found_by_mac_is_remembered(lab):
    devices, run = lab
    switch = devices["192.0.2.66"]
    switch.config = switch.config.replace("TRUNK SDWAN", "TO BOX")
    assert not run()["ready"]
    handoff = " 40  0000.5e00.5301  DYNAMIC  Gi1/0/1\n"
    switch.replies[cutover.MACS] = handoff + " 30  0000.5e00.5302  DYNAMIC  Gi1/0/2\n"
    assert run("rollback")["outcome"].startswith("Completed")
    switch.replies[cutover.MACS] = handoff
    assert run()["plans"]["rollout"][0]["name"] == "GigabitEthernet1/0/2"
    switch.replies[cutover.MACS] = " 40  0000.5e00.9901  DYNAMIC  Gi1/0/1\n"
    assert not run()["ready"]


def test_approval_rules(lab, monkeypatch):
    _, run = lab
    branch = run()
    now = time.time()
    check = dict(
        id="1",
        status="success",
        finished=now,
        result=json.dumps({"mode": "check", "branches": [branch]}),
    )
    body = {
        "check": "1",
        "mode": "rollback",
        "sites": {"East": branch["digest"]},
        "reviewed": True,
        "confirmation": "ROLLBACK 1",
    }
    assert cutover.approve(check, body, now)["mode"] == "rollback"
    for wrong in (
        {"check": "2"},
        {"mode": "rollout"},
        {"sites": {"East": "x"}},
        {"sites": {}},
        {"reviewed": "yes"},
        {"confirmation": "rollback 1"},
    ):
        with pytest.raises(ValueError):
            cutover.approve(check, {**body, **wrong}, now)
    with pytest.raises(ValueError):
        cutover.approve(check, body, now + 3601)
    monkeypatch.delenv("AUTOMATION_CUTOVER")
    with pytest.raises(ValueError, match="execution is off"):
        cutover.approve(check, body, now)


def test_worker_queues_and_expires_an_execution(lab, tmp_path, monkeypatch):
    monkeypatch.setattr(service, "DATA", tmp_path / "data")
    monkeypatch.setattr(settings, "DATA", tmp_path / "data")
    monkeypatch.setenv("ENCRYPTION_KEY", "00" * 32)
    service.initialize()
    client = service.app.test_client()
    client.environ_base["HTTP_AUTHORIZATION"] = "Bearer " + service.key("http").hex()
    client.environ_base["HTTP_X_ACTOR_NAME"] = "admin"
    url = "/work?feature=cutover"
    line = "East;{};{};192.0.2.{};cisco_xe;user;example-secret\n"
    form = {
        "action": "save",
        "workers": {"Devices": 2},
        "uploads": {
            "Devices": line.format("router", "RT-EAST", 65)
            + line.format("switch", "SW-EAST-1", 66)
        },
        "options": {"vlans": "30,32", "p2p": "40", "protected": "33"},
    }
    assert client.post(url, json={**form, "cadence": "daily"}).status_code == 400
    bad = {**form["options"], "vlans": "30,33"}
    assert client.post(url, json={**form, "options": bad}).status_code == 400
    assert client.post(url, json=form).status_code == 200
    assert client.post(url, json={"action": "run"}).status_code == 202
    service.run_job(service.tick(time.time()))
    state = client.get(url).json
    branch = state["selected"]["branches"][0]
    assert state["execution"] and branch["ready"]
    body = {
        "action": "execute",
        "check": state["selected"]["id"],
        "mode": "rollback",
        "sites": {"East": branch["digest"]},
        "reviewed": True,
        "confirmation": "ROLLBACK 1",
    }
    assert client.post(url, json=body).status_code == 202
    assert client.post(url, json=body).status_code == 409
    identifier = service.tick(time.time())
    with monkeypatch.context() as patch:
        patch.setattr(service.time, "time", lambda now=time.time(): now + 301)
        service.run_job(identifier)
    devices, _ = lab
    assert not any(d.changes() for d in devices.values())
    assert "Not started" in client.get(url).json["selected"]["error"]
    # A finished execution cannot reuse the older check.
    assert client.post(url, json=body).status_code == 400
