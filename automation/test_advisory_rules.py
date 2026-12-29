"""Advisory conditions against a simulated switch. Doubt must never read as clear."""

import pytest

import advisory_rules as rules
from advisory_rules import AFFECTED, CLEAR, REVIEW

PORTS = """Proto        Remote      Port      Local       Port  In Out  Stat TTY OutputIF
 17     192.0.2.66         162 192.0.2.65     50040   0   0 10000000   0
 17(v6)   --listen--          --any--           161   0   0 10020001   0
"""
IKE = (
    PORTS + " 17       --listen--          192.0.2.65       500   0   0 10001011   0\n"
)
MODULES = """HTTP server application session modules:
 Session module Name  Handle Status   Secure-status	Description
WEB_EXEC              5      Active   Active         HTTP based IOS EXEC Server
"""
SWITCH = """hostname SW1
aaa group server tacacs+ LOGIN
 server-private 192.0.2.1 key example
 server-private 192.0.2.2 key example
interface GigabitEthernet1/0/1
 switchport mode access
no ip http server
no ip http secure-server
snmp-server community one RO
snmp-server community two RW
end
"""


def judge(identifier, *edits, extra="", title="", model="C1000-24T-4G-L", **outputs):
    config = SWITCH
    for old, new in edits:
        assert old in config
        config = config.replace(old, new)
    state = rules.State(
        "ios",
        "15.2(7)E12",
        model,
        {
            rules.CONFIG: config.replace("end\n", extra + "end\n"),
            rules.UDP: PORTS,
            rules.WEB_MODULES: MODULES,
            rules.SNMP_USERS: "",
            rules.SSH: "SSH Enabled - version 2.0",
            **{getattr(rules, name): text for name, text in outputs.items()},
        },
    )
    return rules.judge("cisco-sa-" + identifier, title, state)[0]


WEB_ON = ("no ip http server", "ip http server")
CASES = [
    # Clear on the plain switch, and affected once the condition exists.
    ("ios-tacacs-hdB7thJw", [("192.0.2.2 key example", "192.0.2.2")], ""),
    ("ios-http-dos-sbv8XRpL", [WEB_ON], ""),
    ("ios-xe-cmd-inject-rPJM8BGL", [WEB_ON], ""),
    (
        "ipsgacl-pg6qfZk",
        [(" switchport mode access", " ip access-group A in\n ip verify source")],
        "",
    ),
    ("ios-xmcp-thbAr34t", [], "service-routing xmcp listen\n"),
    ("iox-xss-LpGkzwtJ", [], "iox\n"),
    ("ios-nxos-xr-udld-dos-W5hGHgtQ", [], "udld enable\n"),
    ("lldp-dos-sBnuHSjT", [], "lldp run\n"),
]


@pytest.mark.parametrize("identifier, edits, extra", CASES)
def test_result_follows_the_configuration(identifier, edits, extra):
    assert judge(identifier) == CLEAR
    assert judge(identifier, *edits, extra=extra) == AFFECTED


def test_negated_lines_do_not_count():
    assert judge("ios-xmcp-thbAr34t", extra="no service-routing xmcp listen\n") == CLEAR


def test_ike():
    v1, v2 = "20180328-ike-dos", "asa-ftd-ios-dos-kPEpQGGK"
    assert judge(v1, UDP=IKE) == AFFECTED and judge(v2, UDP=IKE) == CLEAR
    assert judge(v2, extra="crypto ikev2 profile P\n", UDP=IKE) == AFFECTED
    assert judge(v2, UDP="") == judge(v2, UDP=None) == REVIEW


def test_snmp_views():
    views = "snmp-server view V iso included\n"
    views += "snmp-server view V cafSessionMethodsInfoEntry excluded\n"
    one, two = ("one RO", "one view V RO"), ("two RW", "two view V RW")
    assert judge("snmp-x4LPhte") == AFFECTED
    assert judge("snmp-x4LPhte", one, two, extra=views) == CLEAR
    assert judge("snmp-x4LPhte", one, extra=views) == AFFECTED
    assert judge("iosxe-snmp-dos-ZAqNm4MD", one, two, extra=views) == REVIEW


def test_doubt_is_never_clear():
    web = "ios-xe-cmd-inject-rPJM8BGL"
    hidden = [("no ip http server\n", ""), ("no ip http secure-server\n", "")]
    assert judge("published-tomorrow") == REVIEW
    assert judge(web, *hidden) == REVIEW
    assert judge(web, ("end\n", "")) == REVIEW
    assert judge("20180926-ptp", model="") == REVIEW
    assert judge("snmpv3-qKEYvzsy", SNMP_USERS=None) == REVIEW


def test_title_limits_the_platform():
    known = "ios-xe-cmd-inject-rPJM8BGL"
    for title, model, expected in [
        ("Cisco IOS XE Wireless Controller Software", "C9200L-24P-4G", CLEAR),
        ("Cisco IOS XE Wireless Controller Software", "C9800-40-K9", AFFECTED),
        ("Cisco IOS XE Software for ASR 1000 and ISR 4000", "ISR4331/K9", AFFECTED),
        ("Cisco IOS XE Software for ASR 1000 Series", "ISR4331/K9", CLEAR),
        ("Cisco Catalyst 9000 Series Switches", "ISR4331/K9", CLEAR),
        ("Cisco Catalyst 9000 Series Switches", "UNKNOWN-1", CLEAR),
        ("Cisco Catalyst Switches", "UNKNOWN-1", AFFECTED),
        ("Cisco Catalyst Switches", "", AFFECTED),
    ]:
        assert judge(known, WEB_ON, title=title, model=model) == expected, title


def test_commands_are_read_only():
    for command in rules.COMMANDS:
        assert command.startswith("show ") and "lldp" not in command
