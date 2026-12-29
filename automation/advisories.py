"""Cisco security advisories for listed devices, matched by version and configuration."""

import json
import re
import time
from collections import Counter

import requests
from openpyxl import Workbook

import advisory_rules as rules
import audit

ALLOWED = {audit.VERSION, audit.CLOCK, *rules.COMMANDS}
TOKEN_URL = "https://id.cisco.com/oauth2/default/v1/token"
API_URL = "https://apix.cisco.com/security/advisories/v2/OSType/"
SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
PAUSE_SECONDS = 2.1  # openVuln allows 30 calls a minute.
VERDICTS = (rules.AFFECTED, rules.REVIEW, rules.CLEAR)
NOT_COMPARED = "Matches the version"
DEVICES = ["Hostname", "IP", "Access", "Model", "Software", "Version", "Lookup"]
DEVICES += ["Configuration", *VERDICTS, *SEVERITIES[:3], "Fixed from", "Device clock"]
FINDINGS = ["Hostname", "IP", "Model", "Version", "Severity", "Result", "Reason"]
FINDINGS += ["Advisory", "Title", "First fixed", "Link"]
ADVISORIES = ["Severity", "New", "Advisory", "Title", "CVEs", "CVSS", "Published"]
ADVISORIES += ["Updated", "Software", "Version", "Devices", *VERDICTS]
ADVISORIES += ["First fixed", "Link"]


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
        version = session.show(audit.VERSION) or ""
        kind, release, model = software(version)
        state = None
        if release and kind != "nxos":
            state = rules.State(kind, release, model, read_state(session), version)
        return "OK", (kind, release, model, session.clock, state)
    except Exception:
        return "Session interrupted", None
    finally:
        connection.disconnect()


def read_state(session):
    """{command: output}. The output stays in memory and is never saved."""
    outputs = {}
    for command in rules.COMMANDS:
        try:
            output = session.show(command)
        except Exception:
            break  # A late answer could be mistaken for the next command's.
        outputs[command] = "" if output is None and session.unsupported else output
        if command == rules.CONFIG and not output:
            break
    return outputs


def release_key(version):
    """Sort key for versions such as 17.9.4a and 15.2(7)E12."""
    return [
        (0, int(part), "") if part.isdigit() else (1, 0, part)
        for part in re.findall(r"\d+|[a-z]+", version.lower())
    ]


def train(version):
    """Releases that upgrade within one train: 17.9 or 15.2(7)E."""
    match = re.match(r"\d+\.\d+(?:\(\d+[a-z]*\)[a-z]+)?", version, re.I)
    return re.sub(r"(\d)[a-z]\)", r"\1)", match[0]).lower() if match else version


def fix_for(version, fixes):
    """The nearest fixed release: in the same train when Cisco lists one, else later."""
    fixes = [f for f in fixes or [] if f and f != "NA"]
    fixes = [f for f in fixes if release_key(f) > release_key(version)]
    same = [f for f in fixes if train(f) == train(version)]
    return min(same or fixes, key=release_key, default="")


def assess(details, items):
    """[(verdict, reason, advisory)] for one device."""
    kind, _, _, _, state = details
    findings = []
    for item in items:
        if state and state.config:
            verdict, reason = rules.judge(
                text(item.get("advisoryId")), text(item.get("advisoryTitle")), state
            )
        else:
            verdict = NOT_COMPARED
            reason = (
                "Configuration is compared on IOS and IOS XE only"
                if kind == "nxos"
                else "The configuration was not read completely"
            )
        findings.append((verdict, reason, item))
    return findings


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
    rank = {severity: i for i, severity in enumerate(SEVERITIES)}
    order = {verdict: i for i, verdict in enumerate((*VERDICTS[:2], NOT_COMPARED))}
    devices, findings, results = [], [], {}
    totals = Counter()
    for device, access, details in readings:
        kind, version, model, clock, state = details or ("", "", "", "", None)
        items = found.get((kind, version))
        row = [device["hostname"], device["ip"], access, model, kind, version]
        if not details or items is None:
            devices.append(
                [*row, "Not checked" if details else ""] + [""] * 8 + [clock]
            )
            continue
        assessed = assess(details, items)
        compared = bool(state and state.config)
        verdicts = Counter(verdict for verdict, _, _ in assessed)
        # Without a configuration, every advisory of the version counts.
        counted = rules.AFFECTED if compared else NOT_COMPARED
        severities = Counter(i.get("sir") for v, _, i in assessed if v == counted)
        totals.update({s: 1 for s in SEVERITIES[:2] if severities[s]})
        totals["compared"] += compared
        open_items = [i for v, _, i in assessed if v != rules.CLEAR]
        fixes = [fix_for(version, i.get("firstFixed")) for i in open_items]
        fixed = max(filter(None, fixes), key=release_key, default="")
        if fixed and "" in fixes:
            fixed += f" ({fixes.count('')} without a listed fix)"
        devices.append(
            [*row, "Advisories listed" if items else "None listed by Cisco"]
            + ["Compared" if compared else "Not compared"]
            + [verdicts[v] if compared else "" for v in VERDICTS]
            + [severities[s] for s in SEVERITIES[:3]]
            + [fixed, clock]
        )
        for verdict, reason, item in assessed:
            identifier = text(item.get("advisoryId"))
            results.setdefault((kind, version, identifier), Counter())[verdict] += 1
            findings.append(
                [device["hostname"], device["ip"], model, version]
                + [text(item.get("sir")), verdict, reason, identifier]
                + [text(item.get("advisoryTitle")), text(item.get("firstFixed"))]
                + [text(item.get("publicationUrl"))]
            )
    findings.sort(key=lambda r: (order.get(r[5], 9), rank.get(r[4], 9)))

    rows, fresh = [], set()
    for (kind, version), items in found.items():
        name = f"{kind} {version}"
        if items is None:
            continue
        for item in items:
            identifier = text(item.get("advisoryId"))
            new = name in known and identifier not in known[name]
            if new:
                fresh.add(identifier)
            verdicts = results[kind, version, identifier]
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
                    *(verdicts[v] for v in VERDICTS),
                    text(item.get("firstFixed")),
                    text(item.get("publicationUrl")),
                ]
            )
        known[name] = [text(item.get("advisoryId")) for item in items]
    rows.sort(key=lambda r: r[7], reverse=True)
    rows.sort(key=lambda r: (rank.get(r[0], 9), not r[1]))

    result["metrics"] = {
        "versions": len(versions),
        "versions checked": sum(items is not None for items in found.values()),
        "configurations compared": totals["compared"],
        "devices with critical": totals["Critical"],
        "devices with high": totals["High"],
        "new advisories": len(fresh),
    }
    result["warnings"] = warnings
    book = Workbook()
    book.remove(book.active)
    if findings:
        audit.add_sheet(book, "Findings", FINDINGS, findings)
    audit.add_sheet(book, "Devices", DEVICES, devices)
    if rows:
        audit.add_sheet(book, "Advisories", ADVISORIES, rows)
    book.save(out / "security-advisories.xlsx")
    temporary = saved.with_suffix(".tmp")
    temporary.write_text(json.dumps(known), encoding="utf8")
    temporary.replace(saved)
