"""WLC Checklist tests with simulated controllers. Addresses use documentation ranges."""

from docx import Document
from openpyxl import load_workbook

import audit
import collectors
import wlc

DETAIL = """Number of Clients: 3

MAC Address     SSID       AP Name   State         IP Address       Device-type
-------------------------------------------------------------------------------
0000.5e00.5301  Office     AP-1      Run           192.0.2.10       Laptop
0000.5e00.5302  Office     AP-1      Run           169.254.10.2     Phone
0000.5e00.5303  Guest      AP-2      IP Learn      N/A
"""
XE = {
    "show ap summary": "Number of APs: 2\n" + "\n".join(f"AP-{i}" for i in range(80)),
    "show wireless client summary": "Number of Clients: 3",
    "show wireless stats ap join summary": "Number of APs: 2",
    "show redundancy states": "my state = 13 -ACTIVE\n     peer state = 8  -STANDBY HOT",
    wlc.CLIENTS: DETAIL,
    wlc.EXCLUDED: "Excluded Clients\n0000.5e00.5309  x  Wrong PSK  50",
}
AIREOS = {
    "show ap summary": "Number of APs.................................... 7",
    "show client summary": "Number of Clients................................ 21",
    "show redundancy summary": " Peer State = N/A",
}


class Controller:
    def __init__(self, replies, clock):
        self.replies, self.clock, self.sent = replies, clock, []

    def send_command(self, command, **_):
        self.sent.append(command)
        if command == self.clock:
            return {
                audit.CLOCK: "10:15:30.123 UTC Mon Jan 5 2026",
                "show time": "Time............................. Mon Jan  5 10:15:30 2026",
            }[command]
        return self.replies.get(command, "Incorrect usage.  Use the '?' key.")

    def enable(self):
        pass

    def disconnect(self):
        pass


def test_checklist(tmp_path, monkeypatch):
    controllers = {
        "192.0.2.1": Controller(XE, audit.CLOCK),
        "192.0.2.2": Controller(AIREOS, "show time"),
    }

    def connect(**params):
        if params["host"] not in controllers:
            raise audit.NetmikoAuthenticationException("password in message")
        return controllers[params["host"]]

    monkeypatch.setattr(audit, "ConnectHandler", connect)
    device = dict(username="u", password="example-secret")
    config = {
        "devices": {
            "Controllers": [
                {
                    **device,
                    "hostname": f"WLC-{i}",
                    "ip": f"192.0.2.{i}",
                    "device_type": kind,
                }
                for i, kind in enumerate(("cisco_xe", "cisco_wlc", "cisco_xe"), 1)
            ]
        },
        "workers": {"Controllers": 3},
        "webex": "off",
    }
    result = collectors.execute("wlc-checklist", config, tmp_path / "run")
    assert result["status"] == "partial"
    assert result["metrics"] == {
        "access points": 9,
        "clients": 24,
        "clients with issues": 2,
    }
    name = next(f for f in result["files"] if f.endswith(".docx"))
    book = load_workbook(tmp_path / "run" / "wlc-checklist.xlsx")
    first, second, third = list(book["Summary"].values)[1:]
    assert first[3:9] == (2, 3, 2, 1, "STANDBY HOT", "Fabric and map server")
    assert second[3:5] == (7, 21) and second[9] == "Mon Jan  5 10:15:30 2026"
    assert third[2] == "Authentication failed"
    assert [r[7] for r in book["Client issues"].values][1:] == [
        "Self-assigned address, DHCP failed",
        "No IP address; Stuck in state IP Learn",
    ]
    document = Document(tmp_path / "run" / name)
    text = "\n".join(p.text for p in document.paragraphs)
    assert "First 48 of 81 lines." in text and "example-secret" not in text
    assert len(document.inline_shapes) == 7
    for controller in controllers.values():
        assert controller.sent[1::2] == [controller.clock] * (len(controller.sent) // 2)
