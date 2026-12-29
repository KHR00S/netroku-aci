"""Security Advisories tests. Devices and the Cisco API are simulated."""

import pytest
import requests
from openpyxl import load_workbook

import advisories
import advisory_rules as rules
import audit
import collectors

CONFIG = """hostname R1
no ip http server
no ip http secure-server
snmp-server community example-community RO
end
"""
XE = """Cisco IOS XE Software, Version 17.09.04a
cisco C1111-8P (1RU) processor with 1450000K/6147K bytes of memory.
"""


def test_software_versions():
    assert advisories.software(XE) == ("iosxe", "17.9.4a", "C1111-8P")
    old = "Cisco IOS XE Software, Version 03.16.04b.S - Extended Support Release"
    assert advisories.software(old)[:2] == ("iosxe", "3.16.4bS")
    ios = (
        "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, "
        "RELEASE SOFTWARE (fc3)\nModel number                    : WS-C2960X-24PS-L\n"
    )
    assert advisories.software(ios) == ("ios", "15.2(7)E3", "WS-C2960X-24PS-L")
    nxos = "Software\n  NXOS: version 9.3(8)\nHardware\n  cisco Nexus9000 C93180YC-FX Chassis"
    assert advisories.software(nxos) == ("nxos", "9.3(8)", "Nexus9000 C93180YC-FX")


class Device:
    config = CONFIG

    def send_command(self, command, **_):
        assert command in advisories.ALLOWED
        if command == audit.CLOCK:
            return "10:15:30.123 UTC Mon Jan 5 2026"
        replies = {audit.VERSION: XE, rules.CONFIG: self.config}
        return replies.get(command, "% Invalid input detected at '^' marker.")

    def enable(self):
        pass

    def disconnect(self):
        pass


class Response:
    def __init__(self, status, body):
        self.status_code, self.body = status, body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError("secret in message", response=self)

    def json(self):
        return self.body


def advisory(identifier, severity):
    return {
        "advisoryId": identifier,
        "advisoryTitle": "Example",
        "sir": severity,
        "cves": ["CVE-2026-0001", "NA"],
        "firstFixed": ["17.9.5"],
        "publicationUrl": "https://sec.cloudapps.cisco.com/example",
        "lastUpdated": "2026-01-05T16:00:00",
    }


@pytest.fixture
def run(tmp_path, monkeypatch):
    def connect(**params):
        if params["host"] == "192.0.2.2":
            raise audit.NetmikoTimeoutException("password in message")
        return Device()

    monkeypatch.setattr(audit, "ConnectHandler", connect)
    monkeypatch.setattr(advisories, "PAUSE_SECONDS", 0)
    calls = []

    def go(name, answer, token=200, options=None):
        def get(self, url, params, timeout):
            calls.append((url, params))
            return answer

        monkeypatch.setattr(requests.Session, "get", get)
        monkeypatch.setattr(
            requests.Session,
            "post",
            lambda *a, **k: Response(token, {"access_token": "token"}),
        )
        device = dict(device_type="cisco_xe", username="u", password="example-secret")
        config = {
            "devices": {
                "Devices": [
                    {**device, "hostname": f"R{i}", "ip": f"192.0.2.{i}"}
                    for i in (1, 2)
                ]
            },
            "workers": {"Devices": 2},
            "options": (
                {"client": ["id"], "secret": ["value"]} if options is None else options
            ),
            "webex": "off",
        }
        result = collectors.execute("security-advisories", config, tmp_path / name)
        book = load_workbook(tmp_path / name / "security-advisories.xlsx")
        return result, book, calls

    return go


def table(book, sheet):
    header, *rows = book[sheet].values
    return [dict(zip(header, row)) for row in rows]


def test_advisories_and_new_ones(run):
    first = Response(200, {"advisories": [advisory("cisco-sa-one", "High")]})
    result, book, calls = run("1", first)
    assert result["status"] == "partial" and result["warnings"] == []
    assert calls[0][1]["version"] == "17.9.4a" and "192.0.2" not in str(calls)
    assert result["metrics"]["new advisories"] == 0
    both = [advisory("cisco-sa-one", "High"), advisory("cisco-sa-two", "Critical")]
    result, book, _ = run("2", Response(200, {"advisories": both}))
    newest = table(book, "Advisories")[0]
    assert (newest["Severity"], newest["New"]) == ("Critical", "New")
    assert newest["Advisory"] == "cisco-sa-two" and newest["CVEs"] == "CVE-2026-0001"
    assert result["metrics"]["new advisories"] == 1


def test_configuration_decides_the_result(run, monkeypatch, tmp_path):
    items = [
        advisory("cisco-sa-webui-dos-qdc7qx3", "Critical"),
        advisory("cisco-sa-snmp-x4LPhte", "High"),
        advisory("cisco-sa-not-known-yet", "High"),
        {
            **advisory("cisco-sa-wlc", "High"),
            "advisoryTitle": "Cisco IOS XE Wireless Controller Software Vulnerability",
        },
    ]
    answer = Response(200, {"advisories": items})
    result, book, _ = run("1", answer)
    verdicts = {r["Advisory"][9:]: r["Result"] for r in table(book, "Findings")}
    assert verdicts == {
        "webui-dos-qdc7qx3": rules.CLEAR,
        "snmp-x4LPhte": rules.AFFECTED,
        "not-known-yet": rules.REVIEW,
        "wlc": rules.CLEAR,
    }
    device = table(book, "Devices")[0]
    assert [device[v] for v in advisories.VERDICTS] == [1, 1, 2]
    assert (device["Critical"], device["High"]) == (0, 1)
    assert device["Fixed from"] == "17.9.5"
    assert result["metrics"]["configurations compared"] == 1
    saved = [p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()]
    assert not any(b"example-community" in data for data in saved)

    # A cut-off configuration proves nothing, so every advisory of the version counts.
    monkeypatch.setattr(Device, "config", CONFIG.replace("end\n", ""))
    result, book, _ = run("2", answer)
    device = table(book, "Devices")[0]
    assert device["Configuration"] == "Not compared" and device["High"] == 3
    assert {r["Result"] for r in table(book, "Findings")} == {advisories.NOT_COMPARED}


def test_nearest_fixed_release():
    fix = advisories.fix_for
    assert fix("17.9.4a", ["17.12.1", "17.9.5", "17.9.10"]) == "17.9.5"
    assert fix("17.9.4a", ["17.6.8", "17.15.1", "17.12.4"]) == "17.12.4"
    assert fix("15.2(7)E3", ["15.2(8)E1", "15.2(7)E12"]) == "15.2(7)E12"
    assert fix("17.9.4a", ["17.6.8"]) == fix("17.9.4a", None) == ""


def test_missing_data_is_not_reported_as_safe(run):
    def state(book):
        return table(book, "Devices")[0]["Lookup"]

    result, book, _ = run("1", Response(404, {}))
    assert state(book) == "None listed by Cisco"
    result, book, _ = run("2", Response(500, {}))
    assert state(book) == "Not checked" and "did not answer" in result["warnings"][0]
    result, book, _ = run("3", Response(200, {}), token=401)
    assert state(book) == "Not checked" and "rejected" in result["warnings"][0]
    result, book, _ = run("4", Response(200, {}), options={})
    assert state(book) == "Not checked" and "Settings" in result["warnings"][0]
    assert result["metrics"]["versions checked"] == 0
