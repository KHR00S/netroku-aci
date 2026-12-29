"""Branch Audit tests with simulated devices. Addresses use documentation ranges."""

import os

import pytest
from openpyxl import load_workbook

import audit
import collectors
import service
import settings

SECRET = "example-secret"
VERSION = """Cisco IOS XE Software, Version 17.12.04
Cisco IOS Software [Dublin], ISR Software (ARMV8EL_LINUX_IOSD), Version 17.12.4, RELEASE SOFTWARE (fc1)
System image file is "bootflash:c1100-universalk9.17.12.04.SPA.bin"
"""
AAA = f"""aaa new-model
aaa group server tacacs+ ISE
 server name ISE-1
 server-private 192.0.2.12 key 7 {SECRET}
aaa authentication login default group ISE local
tacacs server ISE-1
 address ipv4 192.0.2.11
"""
BGP = """BGP router identifier 192.0.2.1, local AS number 65001
Neighbor        V           AS MsgRcvd MsgSent   TblVer  InQ OutQ Up/Down  State/PfxRcd
198.51.100.1    4        65010     100     100        5    0    0 1w2d          181
198.51.100.5    4        65020       0       0        1    0    0 never    Idle (Admin)
"""
BGP_CONFIG = """router bgp 65001
 neighbor WAN peer-group
 neighbor WAN route-map FROM-WAN in
 neighbor 198.51.100.1 remote-as 65010
 neighbor 198.51.100.1 peer-group WAN
 neighbor 198.51.100.1 description =primary
 address-family ipv4 vrf OTHER
  neighbor 198.51.100.1 route-map WRONG in
 exit-address-family
 address-family ipv4
  neighbor 198.51.100.1 route-map TO-WAN out
"""
ROUTER = {
    audit.VERSION: VERSION,
    "show bootvar": "BOOT variable = bootflash:c1100-universalk9.17.12.04.SPA.bin,1;",
    audit.AAA: AAA,
    audit.NTP: "Clock is synchronized, stratum 3, reference is 192.0.2.20",
    audit.PEERS: "*~192.0.2.20     198.51.100.9     2     42     64   377  1.0   0.1  0.2",
    audit.TIME: "service timestamps log datetime msec localtime show-timezone\nntp server 192.0.2.20",
    audit.SNMP: f"snmp-server community {SECRET} RO 10",
    audit.BGP: BGP,
    audit.BGP_CONFIG: BGP_CONFIG,
}


class Device:
    def __init__(self, replies):
        self.replies, self.sent, self.closed = replies, [], False

    def enable(self):
        raise ValueError("Enable is not available")

    def send_command(self, command, read_timeout):
        self.sent.append(command)
        if command == audit.CLOCK:
            return "*10:20:30.123 WIB Tue Dec 29 2026"
        return self.replies.get(command, "% Invalid input detected at '^' marker.")

    def disconnect(self):
        self.closed = True


def summary(replies):
    device = Device(replies)
    values, neighbors = audit.inspect(audit.Session(device).show)
    return dict(zip(audit.SUMMARY[3:], values)), neighbors, device


def test_router_and_clock_after_every_command():
    row, neighbors, device = summary(ROUTER)
    assert row["Version"] == "17.12.04"
    assert row["Boot check"] == "Match"
    assert row["AAA login servers"] == "192.0.2.11, 192.0.2.12"
    assert (row["NTP"], row["NTP source"]) == ("Synchronized", "192.0.2.20")
    assert (row["SNMP RO"], row["SNMP RW"], row["SNMP without ACL"]) == (1, 0, 0)
    assert row["Findings"] == "BGP neighbor down"
    assert neighbors == [
        ["198.51.100.1", "65010", "Established", 181, "FROM-WAN", "TO-WAN", "=primary"],
        ["198.51.100.5", "65020", "Idle (Admin)", "", "", "", ""],
    ]
    assert SECRET not in str((row, neighbors))
    assert device.sent[1::2] == [audit.CLOCK] * (len(device.sent) // 2)
    assert all(command.startswith("show ") for command in device.sent)


def test_rejected_commands_are_not_reported_as_faults():
    row, neighbors, _ = summary({audit.VERSION: VERSION})
    assert row["Findings"].startswith("Not readable: ")
    for area in ("AAA", "NTP", "SNMP", "boot variable"):
        assert area in row["Findings"]
    assert "BGP" not in row["Findings"]
    assert row["SNMP RO"] == row["BGP established"] == audit.UNREADABLE
    assert not neighbors


def test_switch_findings():
    row, _, device = summary(
        {
            audit.VERSION: 'Cisco IOS Software, C2960X Software, Version 15.2(7)E3, RELEASE\nSystem image file is "flash:/old.bin"',
            "show boot": "BOOT path-list      : flash:/new.bin",
            audit.AAA: "",
            audit.NTP: "Clock is unsynchronized, stratum 16, no reference clock",
            audit.PEERS: "",
            audit.TIME: "service timestamps log uptime",
            audit.SNMP: f"snmp-server community {SECRET} view all RW",
            audit.BGP: "% BGP not active",
        }
    )
    assert row["Version"] == "15.2(7)E3"
    assert row["Boot check"] == "Different"
    assert row["Findings"].split("; ") == [
        "Boot variable different",
        "Login does not use an AAA server",
        "NTP not synchronized",
        "Log timestamps are not local time",
        "SNMP write community",
        "SNMP community without ACL",
    ]
    assert audit.BGP_CONFIG not in device.sent


def test_boot_and_allowlist():
    stack = "Current Boot Variables:\nBOOT variable = flash:a.bin;\nBoot Variables on next reload:\nBOOT variable = flash:b.bin;"
    assert audit.boot(stack) == "flash:b.bin"
    assert audit.boot("BOOT variable does not exist") == ""
    assert audit.boot("unexpected") is None
    with pytest.raises(ValueError):
        audit.Session(Device({})).show("configure terminal")


@pytest.fixture
def client(tmp_path, monkeypatch):
    for module in (settings, service):
        monkeypatch.setattr(module, "DATA", tmp_path / "private")
    monkeypatch.setenv("ENCRYPTION_KEY", os.urandom(32).hex())
    service.initialize()
    c = service.app.test_client()
    c.environ_base["HTTP_AUTHORIZATION"] = "Bearer " + service.key("http").hex()
    return c


def test_run_through_worker(client, monkeypatch):
    url = "/work?feature=branch-audit"
    rows = [
        f"router-{n};192.0.2.{n};cisco_ios;operator;{SECRET}" for n in (1, 2, 3)
    ]
    form = {"action": "save", "workers": {"Devices": 3}}

    def save(csv):
        return client.post(url, json={**form, "uploads": {"Devices": csv}})

    for bad in (
        rows[0].replace("cisco_ios", "cisco_nxos"),
        rows[0] + "\n" + rows[0].replace("router-1", "other"),
    ):
        response = save(bad)
        assert response.status_code == 400 and SECRET.encode() not in response.data
    assert save("\n".join(rows)).status_code == 200

    devices = []

    def connect(**params):
        if params["host"] == "192.0.2.2":
            raise audit.NetmikoAuthenticationException(SECRET)
        if params["host"] == "192.0.2.3":
            raise audit.NetmikoTimeoutException(SECRET)
        devices.append(Device(ROUTER))
        return devices[-1]

    monkeypatch.setattr(audit, "ConnectHandler", connect)
    identifier = client.post(url, json={"action": "run"}).json["id"]
    assert service.tick(service.time.time()) == identifier
    service.run_job(identifier)
    run = client.get(url).json["selected"]
    assert run["status"] == "partial" and run["webex"] == "Not forwarded"
    assert run["groups"] == {"Devices": {"success": 1, "failed": 2}}
    assert run["metrics"]["BGP down"] == 1
    assert run["files"] == ["branch-audit.xlsx", "failed-hosts.xlsx"]
    assert devices[0].closed

    book = load_workbook(os.path.join(run["folder"], "branch-audit.xlsx"))
    assert [r[2] for r in book["Summary"].iter_rows(min_row=2, values_only=True)] == [
        "OK",
        "Authentication failed",
        "Unreachable",
    ]
    assert book["BGP neighbors"]["I2"].data_type == "s"
    text = str([list(s.values) for s in book]) + str(run)
    assert SECRET not in text
    assert collectors.webex("branch-audit", {"webex": "environment"}) == ("", "")
