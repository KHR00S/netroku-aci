"""Daily wireless controller checklist: read-only evidence in a Word document."""

import ipaddress
import re
import tempfile
from collections import Counter
from datetime import datetime
from pathlib import Path

from docx import Document
from docx.shared import Inches
from openpyxl import Workbook
from PIL import Image

import audit
from pm.capture import evidence_image

CLIENTS = "show wireless client summary detail ipv4"
EXCLUDED = "show wireless exclusionlist"
# (title in the document, command) for each platform.
CHECKS = {
    "cisco_xe": [
        ("Access points", "show ap summary"),
        ("Clients", "show wireless client summary"),
        ("AP join statistics", "show wireless stats ap join summary"),
        ("Fabric and map server", "show wireless fabric summary"),
        ("Redundancy (SSO)", "show redundancy states"),
    ],
    "cisco_wlc": [
        ("Access points", "show ap summary"),
        ("Clients", "show client summary"),
        ("AP join statistics", "show ap join stats summary all"),
        ("Fabric and map server", "show fabric summary"),
        ("Redundancy (SSO)", "show redundancy summary"),
    ],
}
SUMMARY = [
    "Hostname",
    "IP",
    "Access",
    "Access points",
    "Clients",
    "Clients with issues",
]
SUMMARY += ["Excluded clients", "Redundancy", "Not available", "Controller clock"]
ISSUES = ["Hostname", "IP", "Client MAC", "Client IP", "SSID", "AP", "State", "Issue"]
MAC = re.compile(r"^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b", re.I)
PIXELS_PER_INCH = 190
MAX_LINES = 48  # One readable image on an A4 page.


def table(text, first):
    """Rows of a fixed-width table as {heading: value}."""
    lines = text.splitlines()
    head = next((line for line in lines if line.startswith(first)), "")
    starts = [
        (m.start(), m[0].strip())
        for m in re.finditer(r"\S+(?: \S+)*(?=\s{2,}|$)", head)
    ]
    rows = []
    for line in lines:
        if MAC.match(line):
            ends = [s for s, _ in starts[1:]] + [len(line)]
            rows.append({name: line[a:b].strip() for (a, name), b in zip(starts, ends)})
    return rows


def client_issue(row):
    issues = []
    address = row.get("IP Address", "")
    try:
        ip = ipaddress.ip_address(address)
        if ip.is_unspecified:
            issues.append("No IP address")
        elif ip.is_link_local:
            issues.append("Self-assigned address, DHCP failed")
    except ValueError:
        issues.append("No IP address")
    if row.get("State", "Run").lower() != "run":
        issues.append("Stuck in state " + row["State"])
    return "; ".join(issues)


def total(text, pattern):
    match = re.search(pattern + r"\s*[.:]*\s*(\d+)", text or "", re.I)
    return int(match[1]) if match else ""


def redundancy(text):
    if text is None:
        return "Not available"
    peer = re.search(r"peer state\s*[=.]+\s*(?:\d+\s*-\s*)?(.+)", text, re.I)
    return peer[1].strip() if peer else "Review the evidence"


def read_controller(device):
    connection, access = audit.connect(device)
    if not connection:
        return access, {}
    try:
        aireos = device["device_type"] == "cisco_wlc"
        clock = "show time" if aireos else audit.CLOCK
        checks = CHECKS[device["device_type"]]
        extra = [] if aireos else [CLIENTS, EXCLUDED]
        session = audit.Session(
            connection, {clock, *extra, *(command for _, command in checks)}, clock
        )
        evidence, replies = [], {}
        for title, command in checks:
            replies[title] = session.show(command)
            evidence.append((title, command, replies[title], session.clock))
        found = {
            "evidence": evidence,
            "aps": total(replies["Access points"], r"number of APs"),
            "clients": total(replies["Clients"], r"number of clients"),
            "redundancy": redundancy(replies["Redundancy (SSO)"]),
            "issues": [],
            "excluded": "",
        }
        if not aireos:
            rows = table(session.show(CLIENTS) or "", "MAC Address")
            found["issues"] = [
                (row, issue) for row in rows if (issue := client_issue(row))
            ]
            excluded = session.show(EXCLUDED)
            if excluded is not None:
                found["excluded"] = sum(
                    bool(MAC.match(line)) for line in excluded.splitlines()
                )
        found["clock"] = session.clock
        return "OK", found
    except Exception:
        return "Session interrupted", {}
    finally:
        connection.disconnect()


def add_evidence(document, folder, name, title, command, text, clock):
    document.add_heading(title, 2)
    if text is None:
        document.add_paragraph("This controller does not support the command.")
        return
    lines = text.strip().splitlines()
    shown = lines[:MAX_LINES]
    path = Path(folder) / "evidence.png"
    evidence_image(
        "\n".join(
            [
                f"{name}#{command}",
                *shown,
                "",
                f"{name}#show clock",
                clock or "Not reported",
            ]
        ),
        path,
    )
    # Same text size in every image, unless the page is too small for it.
    with Image.open(path) as image:
        width, height = image.size
    size = min(1 / PIXELS_PER_INCH, 6.5 / width, 8.3 / height)
    document.add_picture(str(path), width=Inches(width * size))
    if len(lines) > len(shown):
        document.add_paragraph(f"First {len(shown)} of {len(lines)} lines.")


def run(config, out, result, map_devices, record):
    now = datetime.now()
    document = Document()
    for section in document.sections:
        section.left_margin = section.right_margin = Inches(0.9)
    document.add_heading("WLC Daily Checklist", 0)
    document.add_paragraph(now.strftime("%d %B %Y, %H:%M"))
    overview = document.add_table(rows=1, cols=5, style="Light Grid Accent 1")
    for cell, title in zip(
        overview.rows[0].cells, ("Controller", "Access", "APs", "Clients", "Redundancy")
    ):
        cell.text = title
    summary, issues, states = [], [], Counter()
    with tempfile.TemporaryDirectory() as folder:
        for device, outcome in map_devices(
            config["devices"]["Controllers"],
            config["workers"]["Controllers"],
            read_controller,
        ):
            access, found = outcome or ("Session interrupted", {})
            name = device["hostname"]
            record(result, "Controllers", device, access == "OK")
            missing = [t for t, _, text, _ in found.get("evidence", []) if text is None]
            summary.append(
                [name, device["ip"], access]
                + [found.get("aps", ""), found.get("clients", "")]
                + [len(found["issues"]) if found else "", found.get("excluded", "")]
                + [found.get("redundancy", ""), ", ".join(missing)]
                + [found.get("clock", "")]
            )
            states["aps"] += found.get("aps") or 0
            states["clients"] += found.get("clients") or 0
            for row, issue in found.get("issues", []):
                issues.append(
                    [name, device["ip"], row.get("MAC Address", "")]
                    + [
                        row.get(k, "")
                        for k in ("IP Address", "SSID", "AP Name", "State")
                    ]
                    + [issue]
                )
            for cell, value in zip(
                overview.add_row().cells,
                (
                    f"{name} ({device['ip']})",
                    access,
                    found.get("aps", ""),
                    found.get("clients", ""),
                    found.get("redundancy", ""),
                ),
            ):
                cell.text = str(value)
            document.add_page_break()
            document.add_heading(f"{name} ({device['ip']})", 1)
            if access != "OK":
                document.add_paragraph(f"No evidence was collected: {access}.")
            for item in found.get("evidence", []):
                add_evidence(document, folder, name, *item)
    result["metrics"] = {
        "access points": states["aps"],
        "clients": states["clients"],
        "clients with issues": len(issues),
    }
    document.save(out / f"wlc-checklist-{now:%Y-%m-%d}.docx")
    book = Workbook()
    book.remove(book.active)
    audit.add_sheet(book, "Summary", SUMMARY, summary)
    if issues:
        audit.add_sheet(book, "Client issues", ISSUES, issues)
    book.save(out / "wlc-checklist.xlsx")
