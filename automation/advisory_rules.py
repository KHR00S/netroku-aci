"""Conditions of Cisco security advisories, compared with the state of one IOS or IOS XE device.

`judge` answers AFFECTED only when the conditions under "Vulnerable Products" are proven, and
CLEAR only when a required one is proven absent. Any doubt is REVIEW, never CLEAR.
Never add `show lldp`: Cisco lists it as a way to trigger CVE-2021-34703.
"""

import re

AFFECTED, CLEAR, REVIEW = "Affected", "Not affected", "Check manually"
CONFIG = "show running-config"
UDP, SOCKETS = "show udp", "show ip sockets"
WEB_MODULES = "show ip http server session-module"
SNMP_USERS, SSH = "show snmp user", "show ip ssh"
VSTACK, VTP, CLUSTER = "show vstack config", "show vtp status", "show cluster"
PNP = "show pnp profile"
NBAR = "show ip nbar control-plane | include NBAR state"
TRUSTSEC = "show subsys | include cts_core"
BEEP = "show processes | include bingd"
COMMANDS = [CONFIG, UDP, SOCKETS, WEB_MODULES, SNMP_USERS, VSTACK, VTP, SSH, CLUSTER]
COMMANDS += [PNP, NBAR, TRUSTSEC, BEEP]


class State:
    """Command output of one device: None when unread, empty when the device lacks the command."""

    def __init__(self, kind, version, model, outputs, version_text=""):
        self.kind, self.version, self.model = kind, version, model
        self.outputs, self.version_text = outputs, version_text
        config = outputs.get(CONFIG) or ""
        # A cut-off configuration would make features look absent.
        whole = re.search(r"^hostname ", config, re.M) and re.search(
            r"^end\s*$", config, re.M
        )
        self.config = config if whole else ""

    def has(self, pattern):
        """A matching line. A `no` line counts only when the pattern asks for it."""
        negated = "^no " in pattern or "(?:no )?" in pattern
        for match in re.finditer("(?m)" + pattern, self.config):
            on_break = self.config[match.start() : match.start() + 1] == "\n"
            start = self.config.rfind("\n", 0, match.start() + on_break) + 1
            if negated or not re.match(r"\s*no ", self.config[start : start + 80]):
                return True
        return False

    def out(self, command):
        return self.outputs.get(command)

    def blocks(self, start):
        return re.findall(rf"(?m)^(?:{start}).*(?:\n[ \t].*)*", self.config)

    def udp(self, *ports):
        """Whether one of the local ports is open. None when that is unknown."""
        table = self.out(UDP) or self.out(SOCKETS)
        if not table or "Proto" not in table:
            return None
        local = {
            int(port)
            for port in re.findall(
                r"^\s*17(?:\(v6\))?\s+(?:--listen--|\S+\s+\d+)\s+\S+\s+(\d+)\s",
                table,
                re.M,
            )
        }
        return bool(local & set(ports)) if local else None

    def http(self):
        # Cisco: a server with `active-session-modules none` cannot be exploited.
        plain = self.has(r"^ip http server\b") and not self.has(
            r"^ip http active-session-modules none"
        )
        secure = self.has(r"^ip http secure-server\b") and not self.has(
            r"^ip http secure-active-session-modules none"
        )
        if plain or secure:
            return True
        if self.has(r"^(?:no )?ip http server\b") and self.has(
            r"^(?:no )?ip http secure-server\b"
        ):
            return False
        if self.has(r"^ip http (?:secure-)?server\b"):
            return None
        # The default of a hidden line depends on the release.
        return False if self.out(WEB_MODULES) == "" else None

    def ssh(self):
        text = self.out(SSH)
        match = re.search(r"SSH (Enabled|Disabled)", text or "")
        if match:
            return match[1] == "Enabled"
        return False if text == "" else None

    def snmp_users(self):
        text = self.out(SNMP_USERS)
        return None if text is None else bool(re.search(r"User name:", text, re.I))

    def snmp(self):
        if self.has(r"^snmp-server community "):
            return True
        if self.has(r"^snmp-server group ") and self.snmp_users() is not False:
            return True if self.snmp_users() else None
        return False


# Rule builders. A rule takes a State and returns (verdict, reason).
def three(value, yes, no, unknown):
    if value is None:
        return REVIEW, unknown
    return (AFFECTED, yes) if value else (CLEAR, no)


def feature(pattern, name):
    """The configuration line is the only condition."""
    return lambda s: (
        (AFFECTED, f"{name} is configured")
        if s.has(pattern)
        else (CLEAR, f"{name} is not configured")
    )


def requires(pattern, name, rest="check the other conditions"):
    """The configuration line is one of several conditions."""
    return lambda s: (
        (REVIEW, f"{name} is configured, {rest}")
        if s.has(pattern)
        else (CLEAR, f"{name} is not configured")
    )


def always(s):
    return AFFECTED, "Applies to this version with any configuration"


def web(s):
    return three(
        s.http(),
        "The HTTP or HTTPS server is on",
        "The HTTP and HTTPS servers are off or have no active modules",
        "The configuration does not show the HTTP server state",
    )


def web_with(pattern, name, certain=False):
    def rule(s):
        if s.http() is False:
            return CLEAR, "The HTTP and HTTPS servers are off"
        if not s.has(pattern):
            return CLEAR, f"{name} is not configured"
        if certain and s.http():
            return AFFECTED, f"The HTTP server and {name} are on"
        return REVIEW, f"{name} is configured, check the other conditions"

    return rule


def web_exec(s):
    if s.http() is not True:
        return web(s)
    modules = s.out(WEB_MODULES) or ""
    match = re.search(r"^\s*WEB_EXEC\s+\d+\s+(\w+)\s+(\w+)", modules, re.M)
    if not match:
        if "Session module" in modules:
            return CLEAR, "The WEB_EXEC module is absent"
        return REVIEW, "The WEB_EXEC state is not readable"
    active = (s.has(r"^ip http server\b") and match[1] == "Active") or (
        s.has(r"^ip http secure-server\b") and match[2] == "Active"
    )
    if active:
        return AFFECTED, "The HTTP server and WEB_EXEC are active"
    return CLEAR, "The WEB_EXEC module is not active"


def ike(s):
    return three(
        s.udp(500, 4500, 848),
        "An IKE port (UDP 500, 4500 or 848) is open",
        "No IKE port (UDP 500, 4500 or 848) is open",
        "Open UDP ports are not readable",
    )


def ike_review(s):
    verdict, reason = ike(s)
    if verdict == CLEAR:
        return verdict, reason
    return REVIEW, "IKE may be in use, check the other conditions"


def ikev2(s):
    verdict, reason = ike(s)
    if verdict != AFFECTED:
        return verdict, reason
    if s.has(r"^\s*(?:set )?(?:crypto )?ikev2[ -]profile"):
        return AFFECTED, "An IKE port is open and an IKEv2 profile is configured"
    if s.has(r"ikev2"):
        return REVIEW, "An IKE port is open, check whether IKEv2 is used"
    return CLEAR, "IKEv1 only, no IKEv2 configuration"


def ike_with(pattern, name):
    def rule(s):
        verdict, reason = ike(s)
        if verdict == CLEAR:
            return verdict, reason
        if s.has(pattern):
            return REVIEW, f"{name} is configured, check the other conditions"
        return CLEAR, f"{name} is not configured"

    return rule


def ssh(s):
    return three(
        s.ssh(),
        "The SSH server is on",
        "The SSH server is off",
        "The SSH server state is not readable",
    )


def snmp_mib(objects, needed):
    """SNMP exposes the objects unless every community and group uses a view without them."""

    def rule(s):
        if s.snmp() is not True:
            return three(
                s.snmp(),
                "",
                "SNMP is off",
                "SNMP groups exist but SNMPv3 users are not readable",
            )
        excluded = {}
        for view, oid, action in re.findall(
            r"^snmp-server view (\S+) (\S+) (included|excluded)", s.config, re.M
        ):
            if action == "excluded" and re.search(objects, oid, re.I):
                excluded[view] = excluded.get(view, 0) + 1
        lines = re.findall(r"^snmp-server community .*$", s.config, re.M)
        views = [re.search(r" view (\S+)", line) for line in lines]
        if s.snmp_users():
            lines = re.findall(r"^snmp-server group .*$", s.config, re.M)
            views += [re.search(r" read (\S+)", line) for line in lines]
        if None in views:
            return AFFECTED, "SNMP is on without a view that excludes the objects"
        if all(excluded.get(view[1], 0) >= needed for view in views):
            return CLEAR, "SNMP views exclude the affected objects"
        return REVIEW, "SNMP uses views, check that they exclude the affected objects"

    return rule


def snmpv3(s):
    if s.snmp_users() is False:
        return CLEAR, "There is no SNMPv3 user"
    return REVIEW, "Check for SNMPv3 user lines above 255 characters"


def snmp_acl(s):
    if s.snmp() is False:
        return CLEAR, "SNMP is off"
    if s.snmp_users() is not False:
        return REVIEW, "Check the access list of the SNMPv3 users"
    named = set(re.findall(r"^ip access-list extended ([A-Za-z]\S*)", s.config, re.M))
    lines = re.findall(
        r"^snmp-server (?:community|tftp-server-list|file-transfer|drop).*$",
        s.config,
        re.M,
    )
    if named & {word for line in lines for word in line.split()}:
        return AFFECTED, "SNMP uses an extended named access list"
    return CLEAR, "SNMP uses no extended named access list"


def tacacs_servers(s):
    """[(server, has its own key)]"""
    found = []
    for block in s.blocks(r"aaa group server tacacs\+"):
        for match in re.finditer(r"(?m)^\s+server-private (\S+).*$", block):
            found.append((match[1], " key " in match[0]))
    for block in s.blocks(r"tacacs server \S+"):
        found.append((block.split()[2], bool(re.search(r"(?m)^\s+key ", block))))
    for match in re.finditer(r"(?m)^tacacs-server host (\S+).*$", s.config):
        found.append((match[1], " key " in match[0]))
    return found


def tacacs_key(s):
    servers = tacacs_servers(s)
    if not servers:
        if s.has(r"^tacacs(?:-server| server)"):
            return REVIEW, "TACACS+ is configured but its servers are not readable"
        return CLEAR, "TACACS+ is not used"
    without = [name for name, key in servers if not key]
    if not without:
        return CLEAR, "Every TACACS+ server has a key"
    if s.has(r"^tacacs-server key "):
        return REVIEW, "A TACACS+ server relies on the global key"
    return AFFECTED, "TACACS+ servers without a key: " + ", ".join(without[:3])


def tacacs_client(s):
    if tacacs_servers(s):
        return AFFECTED, "TACACS+ is used"
    if s.has(r"^tacacs"):
        return REVIEW, "TACACS+ lines are configured"
    return CLEAR, "TACACS+ is not used"


def source_guard(s):
    for block in s.blocks(r"interface "):
        if re.search(r"(?m)^\s+ip verify source", block) and re.search(
            r"(?m)^\s+ip access-group", block
        ):
            name = block.split()[1]
            return AFFECTED, f"IP Source Guard and an access list are on {name}"
    return CLEAR, "No port has both IP Source Guard and an access list"


def dhcpv6_client(s):
    if not s.has(r"^ipv6 unicast-routing"):
        return CLEAR, "ipv6 unicast-routing is off"
    if any(re.search(r"ipv6 address dhcp", b) for b in s.blocks(r"interface ")):
        return AFFECTED, "The DHCPv6 client is on"
    return CLEAR, "The DHCPv6 client is not used"


def scp_authorization(s):
    if not s.has(r"^ip scp server enable"):
        return CLEAR, "The SCP server is off"
    if s.has(r"^aaa authorization commands "):
        return AFFECTED, "The SCP server and AAA command authorization are on"
    return CLEAR, "AAA command authorization is not used"


def trustsec(s):
    if s.http() is False:
        return CLEAR, "The HTTP and HTTPS servers are off"
    text = s.out(TRUSTSEC)
    if text is not None and "cts_core" not in text:
        return CLEAR, "The device has no TrustSec"
    if text and s.http():
        return AFFECTED, "The web UI and TrustSec are on"
    return REVIEW, "Check the TrustSec and HTTP server state"


def cdp(s):
    if s.has(r"^no cdp run"):
        return CLEAR, "CDP is off"
    return AFFECTED, "CDP is on"


def cluster_member(s):
    text = s.out(CLUSTER)
    if text is None:
        return REVIEW, "The cluster state is not readable"
    if re.search(r"(command|member) switch for cluster|for cluster", text, re.I):
        return AFFECTED, "The switch is a cluster member"
    return CLEAR, "The switch is not a cluster member"


def cluster_enabled(s):
    text = s.out(CLUSTER)
    if text is None:
        return REVIEW, "The cluster state is not readable"
    if "Not a management cluster member" in text:
        return AFFECTED, "The cluster feature is on without a cluster"
    return CLEAR, "The cluster feature is off"


def telnet(s):
    lines = s.blocks(r"line vty")
    if lines and all(
        re.search(r"(?m)^\s+transport input (?:ssh|none)\s*$", b) for b in lines
    ):
        return CLEAR, "No VTY line accepts Telnet"
    return REVIEW, "Telnet may be allowed, check the model list in the advisory"


HELPER = r"^\s+ip helper-address "


def dhcp_relay(s):
    if s.has(HELPER):
        return AFFECTED, "DHCP relay is used"
    return CLEAR, "DHCP relay is not used"


def dhcp_option82(s):
    if not s.has(HELPER):
        return CLEAR, "DHCP relay is not used"
    if not s.has(r"^\s*ip dhcp relay information") and not s.has(r"^ip dhcp snooping"):
        return CLEAR, "Option 82 is not inserted"
    return REVIEW, "DHCP relay is used, check whether option 82 is inserted"


def smart_install(s):
    if s.has(r"^no vstack\s*$"):
        return CLEAR, "Smart Install is off"
    text = s.out(VSTACK)
    if text is None:
        return REVIEW, "The Smart Install state is not readable"
    if not text.strip():
        return CLEAR, "Smart Install is not supported"
    if re.search(
        r"SmartInstall disabled|Oper(?:ational)? Mode:\s*Disabled", text, re.I
    ):
        return CLEAR, "Smart Install is not active"
    if re.search(r"Role:\s*Client", text, re.I) and re.search(
        r"SmartInstall enabled|Oper(?:ational)? Mode:\s*Enabled", text, re.I
    ):
        return AFFECTED, "The Smart Install client is active"
    if re.search(r"Role:\s*Director", text, re.I):
        return CLEAR, "The device is a Smart Install director, not a client"
    return REVIEW, "Smart Install is active, check its role"


def vtp(s):
    text = s.out(VTP)
    if text is None:
        return REVIEW, "The VTP state is not readable"
    if not text.strip():
        return CLEAR, "VTP is not supported"
    mode = re.search(r"VTP Operating Mode\s*:\s*(.+)", text)
    domain = re.search(r"VTP Domain Name[ \t]*:[ \t]*(.*)", text)
    if not mode or not domain:
        return REVIEW, "The VTP state is not readable"
    if not re.search(r"server|client", mode[1], re.I):
        return CLEAR, f"VTP mode is {mode[1].strip().lower()}"
    if domain[1].strip():
        return CLEAR, "VTP has a domain name"
    return AFFECTED, f"VTP {mode[1].strip().lower()} has no domain name"


def pnp(s):
    text = s.out(PNP)
    if text is None:
        return REVIEW, "The PnP profile is not readable"
    if text.strip():
        return REVIEW, "Check the PnP profile"
    return CLEAR, "There is no PnP profile"


def is_switch(s):
    return bool(re.match(r"WS-C|C1000|C9[2-6]|Catalyst", s.model or "", re.I))


def nbar(s):
    if is_switch(s):
        return CLEAR, "Only routers are affected"
    text = s.out(NBAR)
    if text is None:
        return REVIEW, "The NBAR state is not readable"
    if re.search(r"\bACTIVATED", text):
        return AFFECTED, "NBAR is active"
    return CLEAR, "NBAR is not active"


def router_with(rule):
    return lambda s: (CLEAR, "Only routers are affected") if is_switch(s) else rule(s)


def model(pattern, name, rule=None):
    """Only some models are affected."""

    def check(s):
        if not s.model:
            return REVIEW, "The model is unknown"
        if not re.search(pattern, s.model, re.I):
            return CLEAR, f"Only {name} is affected"
        return rule(s) if rule else (AFFECTED, f"Model {s.model} is affected")

    return check


def review(reason):
    return lambda s: (REVIEW, reason)


def voice(s):
    if s.has(
        r"^(?:dial-peer voice|voice service|telephony-service|sip-ua|voice-port|gateway\s*$)"
    ):
        return REVIEW, "Voice (SIP or H.323) is configured, check the other conditions"
    if s.udp(5060, 1719) is False:
        return CLEAR, "SIP and H.323 are not used"
    return REVIEW, "Check the SIP and H.323 ports"


def adaptive_qos(s):
    return three(
        s.udp(18999),
        "UDP 18999 (Adaptive QoS for DMVPN) is open",
        "UDP 18999 is not open",
        "Open UDP ports are not readable",
    )


def dhcpv6(s):
    if s.has(r"^\s+ipv6 dhcp (?:server|relay)"):
        return AFFECTED, "A DHCPv6 relay or server is on"
    return CLEAR, "No DHCPv6 relay or server is used"


def lisp(s):
    if not s.has(r"^router lisp"):
        return CLEAR, "LISP is not configured"
    if s.has(r"^\s+(?:\S+ )?(?:itr|etr|map-server|map-resolver)\b") or s.has(
        r"proxy-(?:itr|etr)"
    ):
        return AFFECTED, "A LISP tunnel router or map server is on"
    return REVIEW, "LISP is configured, check its role"


def tcp_listener(s):
    if s.ssh() or s.http():
        return AFFECTED, "A TCP service (SSH or HTTP) is on"
    return REVIEW, "Check the TCP services"


def ntp_multicast(s):
    if s.has(r"ntp multicast") and s.has(r"^ip msdp peer"):
        return REVIEW, "NTP multicast and MSDP are configured"
    return CLEAR, "NTP multicast with MSDP is not used"


SECURE_BOOT = [
    # (models, first affected 17.x release)
    (r"^C11\d\d", 8),
    (r"^C1100TG", 7),
    (r"^C8[23]\d\d-|^C8300|^C8200", 8),
    (r"^ISR4", 3),
    (r"^C9200|^C8500L", 8),
    (r"^ASR10", 7),
]


def secure_boot(s):
    release = re.match(r"17\.(\d+)\.", s.version or "")
    if not s.model or not release:
        return REVIEW, "The model or version is not readable"
    for pattern, first in SECURE_BOOT:
        if re.search(pattern, s.model, re.I):
            if int(release[1]) >= first:
                return AFFECTED, f"Model {s.model} is affected with any configuration"
            return CLEAR, "This version precedes the first affected release"
    if re.match(r"C9[3-6]", s.model, re.I):
        return CLEAR, "The model is not listed as affected"
    return REVIEW, "Check the model list in the advisory"


def beep(s):
    if s.has(r"beep listener"):
        return AFFECTED, "NETCONF over BEEP is on"
    text = s.out(BEEP)
    if text is None:
        return REVIEW, "The BEEP process is not readable"
    if "bingd" in text:
        return AFFECTED, "A BEEP listener is active"
    return CLEAR, "BEEP is not used"


def webauth(s):
    if s.http() is False:
        return CLEAR, "The HTTP and HTTPS servers are off"
    if not s.has(r"proxy http|^parameter-map type webauth"):
        return CLEAR, "Web authentication is not configured"
    return REVIEW, "Web authentication is configured, check the other conditions"


ISR_G2 = r"^(?:CISCO)?(?:19|29|39)\d\d"


def t3e3(s):
    if "T3/E3" in s.version_text:
        return AFFECTED, "An SM-X-1T3/E3 module is installed"
    if re.search(r"ISR4451", s.model or "", re.I):
        return REVIEW, "Check for an SM-X-1T3/E3 module"
    return model(
        r"ISR4451|(?:CISCO)?(?:19|29|39)\d\d",
        "ISR G2 and ISR 4451",
        lambda s: (CLEAR, "No SM-X-1T3/E3 module is installed"),
    )(s)


def twamp(s):
    if not s.has(r"^\s*ip sla server twamp"):
        return CLEAR, "The TWAMP server is not configured"
    if s.kind == "iosxe":
        return REVIEW, "The TWAMP server is on, check its debugging"
    return AFFECTED, "The TWAMP server is on"


IOX = r"^iox\s*$"


def iox_800(s):
    if s.has(IOX):
        return REVIEW, "IOx is on, check the other conditions"
    if s.kind == "ios" and re.match(r"(?:C|CISCO)?8\d\d", s.model or "", re.I):
        return REVIEW, "Check whether this ISR 800 uses IOx"
    return CLEAR, "IOx is not configured"


def device_tracking(s):
    if s.kind == "iosxe" and re.match(r"C98", s.model or "", re.I):
        return REVIEW, "Check wireless device tracking on this controller"
    # DHCP snooping and 802.1X can turn tracking on without a device-tracking line.
    if s.has(
        r"^\s*(?:device-tracking|ipv6 (?:snooping|nd raguard|dhcp guard|source-guard))"
        r"|^ip dhcp snooping vlan"
        r"|^\s+(?:dot1x pae|mab|access-session|authentication port-control)"
    ):
        return REVIEW, "A feature that can turn device tracking on is configured"
    return CLEAR, "Device tracking is not configured"


NAT = requires(r"^\s*ip nat (?:inside|outside|enable|source)", "NAT")
CIP = feature(r"^\s*cip enable", "CIP")
INDUSTRIAL = r"^(?:IE|ESS|ESR|IR|CGS|CGR)"
IPV6 = r"^\s+ipv6 (?:address|enable)"
L2TP = requires(
    r"^\s*(?:vpdn|l2tp|pseudowire-class|encapsulation l2tp|xconnect)", "L2TP"
)

RULES = {
    "http-code-exec-WmfP3h3O": requires(
        r"^(?:webvpn (?:gateway|context)|crypto ssl (?:policy|profile))",
        "SSL VPN",
        "check whether the gateway is in service",
    ),
    "snmp-dos-sdxnSUcW": snmp_mib(r"$^", 99),
    "twamp-kV4FHugn": twamp,
    "sisf-dos-ZGwt4DdY": device_tracking,
    "20170727-ospf": feature(r"^router ospf ", "OSPF"),
    "20130801-lsaospf": feature(r"^router ospf ", "OSPF"),
    "20160916-ikev1": ike,
    "20151021-ntp": requires(r"^ntp ", "NTP"),
    "20150408-ntpd": requires(r"^ntp ", "NTP"),
    "20160525-ipv6": feature(IPV6, "IPv6"),
    "20190925-sbxss": web,
    "20190925-cat4000-tcp-dos": model(
        r"45\d\d|4900M|4948",
        "Catalyst 4500/4900",
        review("Check the supervisor or model"),
    ),
    "cat9k-acl-L4K7VXgD": model(
        r"9500X|96\d\d",
        "Catalyst 9500X/9600X",
        review("Check for outbound access lists on VLAN interfaces"),
    ),
    "iox-xss-LpGkzwtJ": feature(IOX, "IOx"),
    "iox-crlf-NvgKTKJZ": feature(IOX, "IOx"),
    "iox-dos-95Fqnf7b": requires(IOX, "IOx"),
    "iox-8whGn5dL": requires(IOX, "IOx", "check whether Docker runs in show iox"),
    "iox-pt-hWGcPf7g": requires(IOX, "IOx"),
    "iox-yuXQ6hFj": iox_800,
    "rdocker-uATbukKn": model(
        INDUSTRIAL,
        "industrial equipment",
        requires(IOX, "IOx", "check Remote Docker Access"),
    ),
    "20180328-lldp": feature(r"^lldp run", "LLDP"),
    "ios-nxos-onepk-rce-6Hhyt4dC": feature(r"^onep\b", "onePK"),
    "ios-nxos-xr-udld-dos-W5hGHgtQ": feature(
        r"^\s*udld (?:enable|aggressive|port)", "UDLD"
    ),
    "snmpv3-qKEYvzsy": snmpv3,
    "snmp-x4LPhte": snmp_mib(r"cafSessionMethodsInfoEntry|ciscoAuthFrameworkMIB", 1),
    "asa-ftd-ios-dos-kPEpQGGK": ikev2,
    "asa-ftd-ios-dos-DOESHWHy": ikev2,
    "ios-http-dos-sbv8XRpL": web_exec,
    "ios-xmcp-thbAr34t": feature(r"service-routing xmcp listen", "XMCP"),
    "ios-tacacs-hdB7thJw": tacacs_key,
    "ipsgacl-pg6qfZk": source_guard,
    "rsvp-dos-OypvgVZf": feature(r"ip rsvp bandwidth", "RSVP"),
    "asaftdios-dhcpv6-cli-Zf3zTv": dhcpv6_client,
    "lldp-dos-sBnuHSjT": feature(r"^lldp run", "LLDP"),
    "tcl-ace-C9KuVKmm": always,
    "20200108-ios-csrf": web,
    "20190925-http-client": always,
    "ios-cli-EB7cZ6yO": feature(r"^shell processing full", "shell processing full"),
    "aaascp-Tyj4fEJm": scp_authorization,
    "ssh-excpt-dos-FzOBQTnk": ssh,
    "ssh-dos-Un22sd2A": ssh,
    "ikev1-NO2ccFWz": ike_with(r"^crypto isakmp fragmentation", "IKEv1 fragmentation"),
    "20190327-ios-infoleak": feature(r"^\s+standby version 2", "HSRPv2"),
    "getvpn-rce-g8qR68sx": feature(r"^crypto (?:gdoi|gkm) group", "GET VPN"),
    "trustsec-dos-7fuXDR2": trustsec,
    "multiprod-ikev2-dos-gPctUqv2": ikev2,
    "ikev2-9p23Jj2a": ikev2,
    "20180926-cdp-dos": cdp,
    "20190327-ipsla-dos": router_with(
        feature(r"^ip sla responder", "IP SLA responder")
    ),
    "ipsla-jw2DJmSv": requires(r"^ip sla responder", "IP SLA responder"),
    "20180926-tacplus": tacacs_client,
    "20170927-ike": ike,
    "20180328-ike-dos": ike,
    "20180328-ike": ike,
    "20150325-ikev2": ike,
    "20140326-ikev2": ike,
    "20190327-cmp-dos": cluster_member,
    "20180926-cmp": cluster_enabled,
    "20170317-cmp": telnet,
    "20180328-dhcpr1": dhcp_option82,
    "20180328-dhcpr2": dhcp_option82,
    "20180328-dhcpr3": dhcp_option82,
    "20170927-dhcp": dhcp_relay,
    "20170927-cip": CIP,
    "cipdos-hkfTZXEx": CIP,
    "20150325-cip": CIP,
    "20160928-cip": CIP,
    "XE-SAP-OPLbze68": CIP,
    "iosxe-cip-dos-9rTbKLt9": CIP,
    "info-disclosure-V4BmJBNF": always,
    "20180926-ptp": model(INDUSTRIAL, "an industrial switch"),
    "profinet-J9QMCHPB": model(INDUSTRIAL, "an industrial switch"),
    "ios-profinet-dos-65qYG3W5": model(INDUSTRIAL, "an industrial switch"),
    "20180328-smi": smart_install,
    "20180328-smi2": smart_install,
    "20160323-smi": smart_install,
    "20160928-smi": smart_install,
    "20130327-smartinstall": smart_install,
    "20180926-vtp": vtp,
    "20170419-energywise": feature(r"^energywise domain", "EnergyWise"),
    "20140806-energywise": feature(r"^energywise domain", "EnergyWise"),
    "isis-sGjyOUHX": requires(r"^router isis", "IS-IS"),
    "ios-dhcpv6-dos-44cMvdDK": dhcpv6,
    "sxp-68TEVzR": feature(r"^cts sxp connection peer", "SXP"),
    "20190327-pnp-cert": pnp,
    "20170927-pnp": pnp,
    "arp-mtfhBfjE": always,
    "20190925-tsec": router_with(
        feature(r"^aaa server radius dynamic-author", "RADIUS CoA")
    ),
    "20170629-snmp": snmp_mib(
        r"transmission\.94|mib-2\.34\.9|ciscoMgmt\.(?:35|95|130)|ciscoAuthFrameworkMIB|ADSL|ALPS|BSTUN",
        5,
    ),
    "20190109-tcp": web,
    "lisp-3gYXs3qP": lisp,
    "tcl-dos-MAZQUnMF": always,
    "snmp-uwBXfqww": snmp_acl,
    "ikev2-ebFrwMPr": ike_with(
        r"^\s*(?:crypto ikev2 )?reconnect\b", "IKEv2 AutoReconnect"
    ),
    "fxo-pattern-bypass-jUXgygYv": requires(r"^voice-port ", "voice port"),
    "splitdns-SPWqpdGW": requires(r"^ip dns (?:name-list|view)", "Split DNS"),
    "iosxe-isdn-q931-dos-67eUZBTf": feature(r"isdn switch-type", "ISDN"),
    "20190327-isdn": feature(r"isdn switch-type", "ISDN"),
    "20190925-sip-dos": voice,
    "sip-Cv28sQw2": voice,
    "20190327-nat64": requires(r"nat64", "NAT64/MAP"),
    "20180328-qos": adaptive_qos,
    "20180926-pnp-memleak": always,
    "20180926-ipv6hbh": feature(IPV6, "IPv6"),
    "20190327-nbar": nbar,
    "iosxe-snmp-dos-ZAqNm4MD": snmp_mib(r"cDhcpv4ServerSubnet", 7),
    "iosxe-lobby-privesc-KwxBqJy": feature(
        r"lobby-admin", "A lobby ambassador account"
    ),
    "scp-dos-duAdXtCg": feature(r"^ip scp server enable", "SCP server"),
    "hardening-iosxe-V8NMuMZJ": always,
    "iosxe-arg-inject-EyDDbh4e": always,
    "iosxe-bing-MGHrFAkd": beep,
    "secboot-UqFD8AvC": secure_boot,
    "iosxe-privesc-su7scvdp": always,
    "20180926-sm1t3e3": t3e3,
    "iosxe-mntc-dos-LZweQcyq": review(
        "Only the start maintenance command can prove this, so it is not run"
    ),
    "xe-secureboot-bypass-B6uYxYSZ": model(
        r"^(?:C9200|ESS|IE)", "Catalyst 9200 or an industrial switch"
    ),
    "XE-FSM-Yj8qJbJc": model(r"^(?:IE-?3|ESS-?3)", "an industrial switch"),
    "20170927-rbip-dos": model(ISR_G2, "ISR G2 (1900, 2900 and 3900)"),
    "20180328-dos": model(
        ISR_G2,
        "ISR G2 with an ISM-VPN module",
        review("Check for an ISM-VPN module in show crypto engine brief"),
    ),
    "20150923-fhs": feature(r"^\s+ipv6 snooping", "IPv6 snooping"),
    "20150923-sshpk": requires(r"^\s*ip ssh pubkey-chain", "SSH public key login"),
    "nbar-dos-LAvwTmeT": feature(r"tunneled-traffic capwap", "NBAR CAPWAP"),
    "c2960L-DpWA9Re4": model(
        r"^WS-C2960L|^WS-CDB",
        "Catalyst 2960-L / CDB-8P",
        requires(r"^dot1x system-auth-control", "802.1X"),
    ),
    "vlan-dos-27Pur5RT": model(
        r"^C9300(?:LM|X)|^C9400X|^C9500-(?:32C|32QC|48Y4C|24Y4C)|^C9500X|^C9600",
        "Catalyst 9300X/9500 high performance/9600",
        review("Check the model list in the advisory"),
    ),
    "aux-333WBz8f": requires(
        r"flowcontrol hardware", "flowcontrol hardware on the AUX port"
    ),
    **{
        x: web
        for x in (
            "webui-dos-qdc7qx3",
            "ios-xe-cmd-inject-rPJM8BGL",
            "ios-webui-HfwnRgk",
            "http-dos-svOdkdBS",
            "webui-multi-ARNHM4v6",
            "iosxe-webui-privesc-j22SaA4z",
            "webui-pthtrv-es7GSb9V",
            "webui-cmdinj-Gje47EMn",
            "webuiapi-inj-Nyrq92Od",
            "iosxe-cswsh-FKk9AzT5",
            "ios-xe-webui-multi-vfTkk7yr",
            "xe-webui-dos-z9yqYQAn",
            "ios-xe-os-cmd-inj-Ef6TV5e9",
        )
    },
    "xe-webui-dos-PtAODAWW": web_with(
        r"http secure-piv-based-auth", "PIV authentication", True
    ),
    "webui-xss-VWyDgjOU": webauth,
    "webui-cmdinj-gVn3OKNC": web_with(r"lobby-admin", "A lobby ambassador account"),
    "webui-cmdij-FzZAeXAy": web_with(r"lobby-admin", "A lobby ambassador account"),
    "webui-csrf-ycUYxkKO": web_with(r"^service internal", "service internal", True),
    "httpsrvr-dos-yOZThut": web_with(r"^telephony-service", "telephony-service", True),
    "20160928-dns": requires(r"^ip dns server", "DNS server"),
    "20160928-aaados": feature(r"^aaa authentication fail-message", "AAA fail banner"),
    "20190327-call-home-cert": requires(r"^service call-home", "Smart Call Home"),
    "20170322-l2tp": L2TP,
    "ios-xe-l2tp-dos-eB5tuFmV": L2TP,
    "20150325-tcpleak": tcp_listener,
    "20180328-bfd": model(r"^WS-C4", "Catalyst 4500"),
    "snmp-dos-USxSyTk5": model(r"^WS-C4", "Catalyst 4500"),
    "20150722-tftp": feature(r"^tftp-server ", "TFTP server"),
    "20140326-nat": NAT,
    "20130327-CVE-2013-1142": NAT,
    "20130327-nat": NAT,
    "20170927-nat": NAT,
    "20140924-nat": NAT,
    "alg-dos-KU9Z8kFX": NAT,
    "alg-dos-hbBS7SZE": NAT,
    "iosxe-h323alg-bypass-4vy2MP2Q": NAT,
    "20100922-nat": NAT,
    "20100324-sccp": NAT,
    "ratenat-pYVLA7wM": requires(
        r"^ip nat translation max-entries", "Rate Limiting NAT"
    ),
    "20140924-rsvp": requires(r"ip rsvp", "RSVP"),
    "20130327-rsvp": requires(r"mpls traffic-eng", "MPLS-TE"),
    "20130925-dhcp": requires(
        r"^\s*(?:ip dhcp pool|ip helper-address)", "DHCP server or relay"
    ),
    "20120926-dhcpv6": requires(r"ipv6 dhcp", "DHCPv6"),
    "20140924-dhcpv6": requires(r"ipv6 dhcp", "DHCPv6"),
    "20160323-dhcpv6": requires(r"ipv6 dhcp", "DHCPv6"),
    "20160928-msdp": requires(
        r"^(?:ip msdp|ipv6 multicast-routing)", "MSDP / IPv6 multicast"
    ),
    "20120328-msdp": requires(r"^ip msdp", "MSDP"),
    "20170322-dhcpc": requires(r"^\s+ip address dhcp", "DHCP client"),
    "20130925-ntp": ntp_multicast,
    "20160323-ios-ikev2": ike_with(
        r"^crypto ikev2 fragmentation", "IKEv2 fragmentation"
    ),
    "20160928-ios-ikev1": ike_with(
        r"^crypto isakmp fragmentation", "IKEv1 fragmentation"
    ),
    "20090923-ipsec": ike_review,
    "20120328-ike": ike_review,
    "iosxe-ikev1-dos-XHk3HzFC": ike_review,
    "ios-bgp-evpn-dos-LNfYJxfF": requires(r"l2vpn evpn", "BGP EVPN"),
    "20160323-l4f": requires(r"waas", "WAAS Express"),
    "20180926-ospfv3-dos": requires(
        r"^\s*(?:router ospfv3|ipv6 router ospf|ospfv3 |ipv6 ospf)", "OSPFv3"
    ),
    "20090923-tunnels": requires(r"^interface Tunnel", "tunnel"),
    "20100324-ldp": requires(r"^\s*mpls (?:ip|ldp|label)", "MPLS LDP"),
    "iosxe-mpls-dos-Ab4OUL3": requires(r"^\s*mpls ", "MPLS"),
    "20190925-identd-dos": feature(r"^ip identd", "Ident"),
    "iosxe-dhcpsn-dos-xBn8Mtks": requires(r"^ip dhcp snooping", "DHCP snooping"),
    "bootp-WuBhNBxA": requires(r"^ip dhcp snooping", "DHCP snooping"),
    "dhcp-dos-T3CXPO9z": requires(r"^ip dhcp snooping", "DHCP snooping"),
    "ios-xe-sda-edge-dos-MBcbG9k": requires(r"^router lisp", "SD-Access (LISP)"),
    "ios-xe-sda-edge-dos-qZWuWXWG": requires(r"^router lisp", "SD-Access (LISP)"),
    "snmpwred-x3MJyf5M": requires(r"random-detect mpls-exp", "WRED MPLS EXP"),
    "appnav-xe-dos-j5MXTR4": requires(r"appnav|service-insertion", "AppNav-XE"),
    "iosxe-6vpe-dos-tJBtf5Zv": requires(r"^zone-pair security", "Zone-Based Firewall"),
    "zbfw-tguGuYq": requires(r"^zone-pair security", "Zone-Based Firewall"),
    "zbfw-pP9jfzwL": requires(r"^zone-pair security", "Zone-Based Firewall"),
    "zbfw-94ckG4G": requires(r"^zone-pair security", "Zone-Based Firewall"),
    "20140924-metadata": requires(r"^metadata flow", "metadata flow"),
    "20140326-ios-sslvpn": requires(r"^webvpn", "SSL VPN"),
    "20140326-ipv6": requires(IPV6, "IPv6"),
    "iosxe-decnet-dos-cuPWDkyL": requires(r"decnet|^clns routing", "DECnet"),
    "20080924-iosips": requires(r"ip ips", "IOS IPS"),
    "20120926-ios-ips": requires(r"ip ips", "IOS IPS"),
    "20090325-mobileip": requires(r"ip(?:v6)? mobile", "Mobile IP"),
    "20110928-dlsw": requires(r"^dlsw", "DLSw"),
    "20130327-pt": requires(r"^translate ", "protocol translation"),
    "20130925-ipv6vfr": requires(IPV6, "IPv6"),
    "qfp-ipsec-GQmqvtqV": ike_review,
    **{
        x: requires(r"autonomic", "Autonomic Networking")
        for x in (
            "20170726-aniacp",
            "20170726-anidos",
            "20170320-aniipv6",
            "20170320-ani",
            "20170726-anicrl",
        )
    },
    **{
        x: voice
        for x in (
            "20160928-h323",
            "20140924-sip",
            "20160323-sip",
            "20090325-sip",
            "20080924-sip",
            "20090923-sip",
            "20100922-sip",
            "20110928-sip",
            "20100324-h323",
            "20090923-h323",
            "20100922-h323",
        )
    },
    "c2960-3560-sboot-ZtqADrHq": model(
        r"^WS-C(?:2960(?:X|XR|CX)|3560CX)", "Catalyst 2960X/2960CX/3560CX"
    ),
    "dmi-acl-bypass-Xv8FO8Vz": requires(
        r"^\s*(?:netconf|restconf)", "NETCONF/RESTCONF"
    ),
    "ncossh-dos-ZAkfOdq8": requires(r"^netconf", "NETCONF"),
    "aaa-Yx47ZT8Q": requires(r"^\s*(?:netconf|restconf)", "NETCONF/RESTCONF"),
    **{
        x: requires(r"^(?:iox|app-hosting)", "IOx")
        for x in (
            "iox-priv-escalate-Xg8zkyPk",
            "iosxe-iox-app-host-mcZcnsBt",
            "iox-cmdinj-RkSURGHG",
            "iox-usb-guestshell-WmevScDj",
            "unauth-file-access-eBTWkKVW",
        )
    },
}

# (title, roles, model pattern, name). The first match decides what a title covers.
PLATFORMS = [
    (r"Smart Install", {"switch"}, "", "switches"),
    (r"9500X and 9600X", None, r"C9500X|C96\d\d", "Catalyst 9500X and 9600X"),
    (
        r"3650 and (Catalyst )?3850|Catalyst 3[68]50",
        None,
        r"3650|3850",
        "Catalyst 3650 and 3850",
    ),
    (r"2960-L|2960L", None, r"2960L|2960-L|C1000", "Catalyst 2960-L"),
    (
        r"2960X, 2960XR, 2960CX",
        None,
        r"2960X|2960XR|2960CX|3560CX",
        "Catalyst 2960X, 2960XR and 2960CX",
    ),
    (r"Catalyst 1000 and 2960L", None, r"C1000|2960L", "Catalyst 1000 and 2960L"),
    (r"9800.{0,40}Cloud|9800-CL", None, r"C9800-CL", "Catalyst 9800-CL"),
    (
        r"Wireless (LAN )?Controller|Catalyst 9800|CW9800|\bWLC\b",
        {"wlc"},
        "",
        "wireless controllers",
    ),
    (
        r"Catalyst 9000|Catalyst 9[2-6]00|Catalyst and Rugged Series Switches",
        {"switch"},
        r"^C9[2-6]",
        "Catalyst 9000 switches",
    ),
    (
        r"Catalyst Switches|Catalyst \S+ Series Switches|Series Switches",
        {"switch"},
        "",
        "Catalyst switches",
    ),
    (
        r"Integrated Services Router|\bISR\b",
        {"router"},
        "",
        "Integrated Services Routers",
    ),
]
# Titles can name these beside another platform, so each match widens what is covered.
OTHERS = [
    (
        r"\bASR\b|Aggregation Services Router",
        None,
        r"^ASR",
        "Aggregation Services Routers",
    ),
    (r"\bNCS\b", None, r"^NCS", "NCS"),
    (r"\bcBR", None, r"^CBR", "cBR"),
    (
        r"Industrial (?:Ethernet|Routers|Integrated)|\bIR\d{3,4}\b|\bCGR\b|Connected Grid|Embedded Services",
        None,
        INDUSTRIAL,
        "industrial equipment",
    ),
]


def role(s):
    if re.match(r"C98|CW98|AIR-", s.model or "", re.I):
        return "wlc"
    if is_switch(s):
        # A Catalyst 9000 switch can also run an embedded wireless controller.
        return "" if not s.config or s.has(r"^wireless ") else "switch"
    return (
        "router"
        if re.match(r"ISR|C[18]\d\d|CISCO|ASR|\d{3,4}\b", s.model or "", re.I)
        else ""
    )


def other_platform(title, s):
    """The platforms an advisory title covers when this device is none of them."""
    named = [p for p in PLATFORMS if re.search(p[0], title, re.I)][:1]
    named += [p for p in OTHERS if re.search(p[0], title, re.I)]
    kind = role(s)
    if not named or not s.model:
        return ""
    for _, roles, pattern, _ in named:
        if pattern:
            if re.search(pattern, s.model, re.I):
                return ""
        elif not kind or kind in roles:
            return ""
    return " or ".join(p[3] for p in named)


def judge(identifier, title, s):
    platform = other_platform(title, s)
    if platform:
        return CLEAR, f"Only {platform} can be affected"
    if not s.config:
        return REVIEW, "The configuration was not read completely"
    rule = RULES.get(re.sub(r"^cisco-sa-", "", identifier, flags=re.I))
    if not rule:
        return REVIEW, "No automatic rule yet, read the conditions in the advisory"
    return rule(s)
