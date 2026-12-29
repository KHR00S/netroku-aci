"""WLC Checklist tests with simulated controllers. Addresses use documentation ranges."""

import asyncio
import base64
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from docx import Document
from openpyxl import load_workbook

import audit
import collectors
import wlc
import wlc_web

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


PASSWORD = "example-secret"
MENU = {
    "MONITOR": ["Summary", "Clients", "Statistics", "Redundancy"],
    "CONTROLLER": ["Fabric Configuration"],
}
ROWS = [
    [
        "00:00:5e:00:53:01",
        "192.0.2.10",
        "AP-1",
        "P",
        "Office",
        "a",
        "ac",
        "Associated",
        "Yes",
    ],
    [
        "00:00:5e:00:53:02",
        "169.254.1.9",
        "AP-1",
        "P",
        "Office",
        "b",
        "ac",
        "Associated",
        "No",
    ],
    [
        "00:00:5e:00:53:03",
        "192.0.2.11",
        "AP-2",
        "P",
        "Guest",
        "c",
        "ac",
        "Excluded",
        "Yes",
    ],
]
TABLE = "<table>%s</table>" % "".join(
    "<tr>%s</tr>" % "".join(f"<td><input readonly value='{c}'></td>" for c in row)
    for row in ROWS
)
STYLE = "<style>body{font:20px sans-serif} b{display:block;margin:150px 0 0 60px;background:#246;color:#fff;padding:90px}</style>"
XE_PAGE = STYLE + """<div id=app></div><script>
const app = document.getElementById('app')
const login = () => { app.innerHTML = '<input id=username><input id=password type=password><button id=login>Log in</button>'
  document.getElementById('login').onclick = async () => {
    const ok = await fetch('/login', {method: 'POST', body: document.getElementById('password').value})
    if (ok.status === 200) { sessionStorage.in = 1; location.hash = '#/dashboard' } } }
const show = () => { if (!sessionStorage.in) return login()
  const page = location.hash.slice(2)
  app.innerHTML = `<b>${page}</b><p>192.0.2.10 192.0.2.1 169.254.3.3</p><a href="#" onclick="document.title='opened';return false">Redundancy</a>`
    + (window.told ? '' : '<div style="position:fixed;inset:200px;background:#fff"><button onclick="told=1;this.parentNode.remove()">OK</button></div>')
    + (page === 'statistics' ? '<div class=spinner style="position:fixed;inset:0;background:#fff"></div>' : '') }
addEventListener('hashchange', show); show()</script>"""


class Web(BaseHTTPRequestHandler):
    """The parts of both controller web pages that the capture relies on."""

    requests = []

    def log_message(self, *_):
        pass

    def reply(self, body, status=200, **headers):
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.send_header("Content-Length", str(len(body.encode())))
        self.end_headers()
        self.wfile.write(body.encode())

    def do_POST(self):
        self.requests.append(("POST", self.path))
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        self.reply("", 200 if body == PASSWORD else 401)

    def do_GET(self):
        self.requests.append(("GET", self.path))
        if self.path.startswith("/webui"):
            return self.reply(XE_PAGE, Content_Type="text/html")
        expected = "Basic " + base64.b64encode(f"u:{PASSWORD}".encode()).decode()
        if self.headers.get("Authorization") != expected:
            return self.reply("", 401, WWW_Authenticate='Basic realm="x"')
        links = lambda names, to: "".join(  # noqa: E731
            f"<a href='/{to}/{n}' target={'left' if to == 'menu' else 'content'}>{n}</a> "
            for n in names
        )
        path = self.path.replace("%20", " ").rsplit("/", 1)[-1]
        body = STYLE
        if path == "frameset.html":
            body = "<frameset rows='80,*'><frame src=/top/top><frameset cols='300,*'>"
            body += "<frame name=left src=/menu/MONITOR><frame name=content src=/page/Summary>"
            body += "</frameset></frameset>"
        elif path == "top":
            body += links(MENU, "menu")
        elif path in MENU:
            body += links(MENU[path], "page")
            body += links(["AP Join", "Control Plane", "Summary"], "page")
        elif path in ("Clients", "mobile_station_list.html"):
            body += TABLE
        else:
            body += (
                f"<b>{path}</b><p>Controller page with enough text to be complete.</p>"
            )
        self.reply(body, Content_Type="text/html")


@pytest.fixture
def web(tmp_path, monkeypatch):
    """An HTTPS server that stands in for the web pages of every controller."""

    async def launch():
        async with wlc_web.async_playwright() as playwright:
            await (await playwright.chromium.launch()).close()

    try:
        asyncio.run(launch())
    except Exception:
        pytest.skip("Chromium is not installed")
    key, certificate = tmp_path / "key.pem", tmp_path / "certificate.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1"]
        + ["-subj", "/CN=localhost", "-keyout", str(key), "-out", str(certificate)],
        check=True,
        capture_output=True,
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), Web)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"https://127.0.0.1:{server.server_port}"
    monkeypatch.setattr(wlc_web, "address", lambda device: url)
    monkeypatch.setattr(wlc_web, "SPEED", 0.01)
    monkeypatch.setattr(Web, "requests", [])

    async def ping(ip, count, wait):
        return ip == "192.0.2.11", f"PING {ip}\n{count} packets transmitted"

    monkeypatch.setattr(wlc_web, "ping", ping)
    yield Web
    server.shutdown()


def controller(kind, name="WLC-1", ip="192.0.2.1", password=PASSWORD):
    return dict(hostname=name, ip=ip, device_type=kind, username="u", password=password)


def test_web_pages_are_captured(web, tmp_path):
    devices = [controller("cisco_xe"), controller("cisco_wlc", "WLC-2", "192.0.2.2")]
    new, old = wlc_web.screenshots(devices, 2, tmp_path)
    assert new["error"] == old["error"] == ""
    titles = [title.format(name="WLC-1") for title, _, _ in wlc_web.CAPTURES]
    assert [title for title, _ in new["shots"]] == titles
    assert (
        len(old["shots"]) == 5 and len({p.read_bytes() for _, p in old["shots"]}) == 5
    )
    assert old["clients"] == ROWS and new["clients"] is None
    # The login is the only thing ever submitted.
    assert {r for r in web.requests if r[0] != "GET"} == {("POST", "/login")}


def test_a_rejected_login_is_reported(web, tmp_path):
    devices = [
        controller("cisco_xe", password="wrong"),
        controller("cisco_wlc", password="x"),
    ]
    for page in wlc_web.screenshots(devices, 2, tmp_path):
        assert (
            page["shots"] == [] and page["error"] == "The web page rejected the login"
        )


def test_ping_uses_a_client_that_answers(monkeypatch):
    text = (
        "192.0.2.1 169.254.3.3 192.0.2.10 192.0.2.11 255.255.255.0 999.1.1.1 192.0.2.10"
    )
    addresses = wlc_web.client_addresses(text, "192.0.2.1")
    assert addresses == ["192.0.2.10", "192.0.2.11"]

    async def ping(ip, count, wait):
        return ip == "192.0.2.11", "reply"

    monkeypatch.setattr(wlc_web, "ping", ping)
    lines = asyncio.run(wlc_web.ping_client(addresses))
    assert lines[:3] == ["$ ping -c 4 192.0.2.11", "reply", "$ date"]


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

    def screenshots(devices, workers, folder):
        path = tmp_path / "page.png"
        wlc_web.Image.new("RGB", (160, 90), "navy").save(path)
        shots = [(title, path) for title, _, _ in wlc_web.CAPTURES]
        return [
            {"shots": shots, "error": "", "clients": None},
            {"shots": shots, "error": "", "clients": ROWS},
            {"shots": [], "error": "The web page rejected the login", "clients": None},
        ]

    monkeypatch.setattr(wlc_web, "screenshots", screenshots)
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
        "screenshots": 10,
        "access points": 9,
        "clients": 24,
        "clients with issues": 3,
    }
    name = next(f for f in result["files"] if f.endswith(".docx"))
    book = load_workbook(tmp_path / "run" / "wlc-checklist.xlsx")
    first, second, third = list(book["Summary"].values)[1:]
    assert first[3:9] == (2, 3, 2, 1, "STANDBY HOT", None)
    assert second[3:7] == (7, 21, 1, 1) and second[9] == "Mon Jan  5 10:15:30 2026"
    assert third[2] == "Authentication failed"
    assert third[10:] == (0, "The web page rejected the login")
    assert [r[7] for r in book["Client issues"].values][1:] == [
        "Self-assigned address, DHCP failed",
        "No IP address; Stuck in state IP Learn",
        "Self-assigned address, DHCP failed; Not authenticated",
    ]
    document = Document(tmp_path / "run" / name)
    text = "\n".join(p.text for p in document.paragraphs)
    assert "1. WLC-1 (192.0.2.1)" in text and "example-secret" not in text
    assert "Not captured automatically: The web page rejected the login." in text
    assert len(document.inline_shapes) == 10
    for device in controllers.values():
        assert device.sent[1::2] == [device.clock] * (len(device.sent) // 2)
