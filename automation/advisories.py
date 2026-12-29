"""Cisco security advisories for the software versions running on listed devices."""

import json
import re
import time
from collections import Counter

import requests
from openpyxl import Workbook

import audit

ALLOWED = {audit.VERSION, audit.CLOCK}
TOKEN_URL = "https://id.cisco.com/oauth2/default/v1/token"
API_URL = "https://apix.cisco.com/security/advisories/v2/OSType/"
SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
PAUSE_SECONDS = 2.1  # openVuln allows 30 calls a minute.
DEVICES = ["Hostname", "IP", "Access", "Model", "Software", "Version", "Lookup"]
DEVICES += [*SEVERITIES[:3], "Device clock"]
ADVISORIES = ["Severity", "New", "Advisory", "Title", "CVEs", "CVSS", "Published"]
ADVISORIES += ["Updated", "Software", "Version", "Devices", "First fixed", "Link"]


def software(text):
    """(Cisco OS type, version as the API spells it, model)."""
    nxos = re.search(r"^\s*(?:NXOS|system):\s+version\s+(\S+)", text, re.M | re.I)
    if nxos:
        model = re.search(r"^\s*cisco (Nexus\s?\S+(?: C\S+)?)", text, re.M | re.I)
        return "nxos", nxos[1], model[1] if model else ""
    release = audit.version(text)[0]
    model = re.search(r"^Model Number\s*:\s*(\S+)", text, re.M | re.I) or re.search(
        r"^cisco (\S+) .*(?:processor|memory)", text, re.M | re.I
    )
    model = model[1] if model else ""
    if not release or "(" in release:
        return "ios", release, model
    # 17.09.04a is listed as 17.9.4a, and 03.16.04b.S as 3.16.4bS.
    release = re.sub(r"^(\d+\.\d+\.\d+[a-z]*)\.([A-Z]+)$", r"\1\2", release)
    release = ".".join(re.sub(r"^0+(?=\d)", "", part) for part in release.split("."))
    return "iosxe", release, model


def read_device(device):
    connection, access = audit.connect(device)
    if not connection:
        return access, None
    try:
        session = audit.Session(connection, ALLOWED)
        return "OK", (*software(session.show(audit.VERSION) or ""), session.clock)
    except Exception:
        return "Session interrupted", None
    finally:
        connection.disconnect()


class Cisco:
    """openVuln client. Only a software type and version are ever sent."""

    def __init__(self, identifier, secret):
        self.http = requests.Session()
        response = self.http.post(
            TOKEN_URL,
            data={
                "grant_type": "client_credentials",
                "client_id": identifier,
                "client_secret": secret,
            },
            timeout=30,
        )
        response.raise_for_status()
        self.http.headers["Authorization"] = "Bearer " + response.json()["access_token"]

    def advisories(self, kind, version):
        found = []
        for page in range(1, 21):
            time.sleep(PAUSE_SECONDS)
            response = self.http.get(
                API_URL + kind,
                params={"version": version, "pageIndex": page, "pageSize": 100},
                timeout=60,
            )
            if response.status_code == 404:
                break  # Cisco lists nothing for this version.
            response.raise_for_status()
            items = response.json().get("advisories") or []
            found += items
            if len(items) < 100:
                break
        return found


def lookup(options, versions):
    """({version: advisories or None}, warnings)."""
    found, warnings = dict.fromkeys(versions), []
    if not versions:
        return found, warnings
    if not options.get("client") or not options.get("secret"):
        return found, ["Add Cisco API credentials in Settings to look up advisories."]
    try:
        cisco = Cisco(options["client"][0], options["secret"][0])
    except (requests.RequestException, ValueError, KeyError) as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)
        reason = (
            "Cisco rejected the API credentials."
            if status in (400, 401, 403)
            else "The worker cannot reach id.cisco.com."
        )
        return found, [reason]
    failed = 0
    for kind, version in versions:
        try:
            found[kind, version] = cisco.advisories(kind, version)
        except (requests.RequestException, ValueError):
            failed += 1
    if failed:
        warnings.append(f"Cisco did not answer for {failed} software versions.")
    return found, warnings


def text(value):
    if isinstance(value, list):
        return ", ".join(str(v) for v in value if v and v != "NA")
    return "" if value in (None, "NA") else str(value)


def run(config, out, result, map_devices, record):
    readings, versions = [], Counter()
    for device, outcome in map_devices(
        config["devices"]["Devices"], config["workers"]["Devices"], read_device
    ):
        access, details = outcome or ("Session interrupted", None)
        if details and not details[1]:
            access, details = "Version not readable", None
        record(result, "Devices", device, bool(details))
        readings.append((device, access, details))
        if details:
            versions[details[:2]] += 1
    found, warnings = lookup(config.get("options", {}), sorted(versions))

    saved = out.parent / "latest.json"
    try:
        known = json.loads(saved.read_text(encoding="utf8"))
    except (OSError, ValueError):
        known = {}
    rows, counts, fresh = [], {}, set()
    for (kind, version), items in found.items():
        name = f"{kind} {version}"
        if items is None:
            continue
        counts[kind, version] = Counter(item.get("sir") for item in items)
        for item in items:
            identifier = text(item.get("advisoryId"))
            new = name in known and identifier not in known[name]
            if new:
                fresh.add(identifier)
            rows.append(
                [
                    text(item.get("sir")),
                    "New" if new else "",
                    identifier,
                    text(item.get("advisoryTitle")),
                    text(item.get("cves")),
                    text(item.get("cvssBaseScore")),
                    text(item.get("firstPublished"))[:10],
                    text(item.get("lastUpdated"))[:10],
                    kind,
                    version,
                    versions[kind, version],
                    text(item.get("firstFixed")),
                    text(item.get("publicationUrl")),
                ]
            )
        known[name] = [text(item.get("advisoryId")) for item in items]
    rank = {severity: i for i, severity in enumerate(SEVERITIES)}
    rows.sort(key=lambda r: r[7], reverse=True)
    rows.sort(key=lambda r: (rank.get(r[0], 9), not r[1]))

    devices = []
    for device, access, details in readings:
        kind, version, model, clock = details or ("", "", "", "")
        count = counts.get((kind, version))
        lookup_state = ""
        if details:
            lookup_state = (
                "Not checked"
                if count is None
                else "Advisories listed" if count else "None listed by Cisco"
            )
        devices.append(
            [device["hostname"], device["ip"], access, model, kind, version]
            + [lookup_state]
            + [count[s] if count is not None else "" for s in SEVERITIES[:3]]
            + [clock]
        )
    affected = [counts.get(details[:2]) or {} for _, _, details in readings if details]
    result["metrics"] = {
        "versions": len(versions),
        "versions checked": len(counts),
        "devices with critical": sum(bool(c.get("Critical")) for c in affected),
        "devices with high": sum(bool(c.get("High")) for c in affected),
        "new advisories": len(fresh),
    }
    result["warnings"] = warnings
    book = Workbook()
    book.remove(book.active)
    if rows:
        audit.add_sheet(book, "Advisories", ADVISORIES, rows)
    audit.add_sheet(book, "Devices", DEVICES, devices)
    book.save(out / "security-advisories.xlsx")
    temporary = saved.with_suffix(".tmp")
    temporary.write_text(json.dumps(known), encoding="utf8")
    temporary.replace(saved)
