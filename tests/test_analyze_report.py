import json
import re
from pathlib import Path

from vulnpipe.analyze import build_report, grade, group_issues
from vulnpipe.knowledge import eol_findings, plainify, service_findings
from vulnpipe.models import Finding, Host, Service, Severity
from vulnpipe.nmap_scan import parse_nmap_xml
from vulnpipe.openvas_scan import parse_openvas_xml
from vulnpipe.report import md, render_html, render_json, render_markdown

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def sample_report(**kw):
    n = parse_nmap_xml((SAMPLES / "nmap_sample.xml").read_bytes())
    o = parse_openvas_xml((SAMPLES / "openvas_sample.xml").read_bytes())
    findings = service_findings(n.hosts) + eol_findings(n.hosts) + o.findings
    return build_report(n.hosts, findings, hostnames=o.hostnames, nmap_ran=True, openvas_ran=True, **kw)


def test_service_rules_find_expected_risks():
    n = parse_nmap_xml((SAMPLES / "nmap_sample.xml").read_bytes())
    keys = {(f.host, f.key) for f in service_findings(n.hosts)}
    assert ("192.168.56.20", "svc-telnet") in keys
    assert ("192.168.56.30", "svc-rdp") in keys
    assert ("192.168.56.50", "svc-redis") in keys
    assert ("192.168.56.40", "svc-http-only") in keys       # printer: HTTP only
    assert ("192.168.56.1", "svc-http-only") not in keys    # router has HTTPS too
    assert not any(k == "svc-http-only" for h, k in keys if h.endswith(".50"))


def test_eol_rules_including_backdoor():
    n = parse_nmap_xml((SAMPLES / "nmap_sample.xml").read_bytes())
    keys = {f.key for f in eol_findings(n.hosts)}
    assert {"sw-vsftpd-234", "sw-apache-old", "sw-openssh-old", "sw-mysql-old"} <= keys
    modern = [Host("10.0.0.1", services=[Service(22, name="ssh", product="OpenSSH", version="9.6p1"),
                                         Service(80, name="http", product="Apache httpd", version="2.4.58")])]
    assert eol_findings(modern) == []
    assert eol_findings([Host("10.0.0.2", services=[Service(21, name="ftp", product="vsftpd", version="3.0.5")])]) == []


def test_same_service_merged_across_scanners_without_losing_advice():
    rep = sample_report()
    redis = [i for i in rep["issues"] if any(a["port"] == 6379 for a in i["affected"])]
    assert len(redis) == 1
    assert set(redis[0]["sources"]) == {"nmap", "openvas"}
    assert redis[0]["related_findings"], "merged advice must be preserved"
    mysql = [i for i in rep["issues"] if any(a["port"] == 3306 for a in i["affected"])]
    assert len(mysql) == 1 and len(mysql[0]["related_findings"]) == 2


def test_same_issue_on_many_hosts_is_one_issue():
    fs = [Finding("openvas", f"10.0.0.{n}", "Weak thing", 5.0, port=80, key="k") for n in (3, 1, 2)]
    issues = group_issues(fs)
    assert len(issues) == 1 and [a[0] for a in issues[0].affected] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


def test_confirmed_findings_outrank_banner_guesses_in_same_band():
    guess = Finding("nmap", "10.0.0.1", "Guess", 10.0, key="g", confidence=65)
    sure = Finding("nmap", "10.0.0.2", "Sure", 9.1, key="s", confidence=95)
    assert [i.title for i in group_issues([guess, sure])] == ["Sure", "Guess"]


def test_ranking_is_severity_first():
    fs = [Finding("openvas", "10.0.0.1", "low", 3.0, key="a"), Finding("openvas", "10.0.0.1", "crit", 9.5, key="b"),
          Finding("openvas", "10.0.0.1", "med", 5.0, key="c")]
    assert [i.severity for i in group_issues(fs)] == [Severity.CRITICAL, Severity.MEDIUM, Severity.LOW]


def test_grading_rules():
    def issue(sev, n=1):
        return group_issues([Finding("openvas", f"10.0.0.{k}", f"t{sev}", {4: 9.5, 3: 8, 2: 5, 1: 2}[sev], key=f"k{sev}") for k in range(n)])[0]
    assert grade([])[0] == "A"
    assert grade([], complete=False)[0] == "B"                      # partial scan never gets an A
    assert grade([issue(1)])[0] == "A"
    assert grade([issue(4)])[0] == "D"                              # one critical -> at best D
    crit2 = group_issues([Finding("openvas", "10.0.0.1", "a", 9.5, key="a"), Finding("openvas", "10.0.0.1", "b", 9.5, key="b")])
    assert grade(crit2)[0] == "F"
    assert "Provisional" in grade([], complete=False)[1]


def test_clean_network_report():
    rep = build_report([Host("10.0.0.1")], [], nmap_ran=True)
    assert rep["summary"]["grade"] == "A" and rep["priorities"] == []
    html = render_html(rep)
    assert "Nothing needs urgent attention" in html


def test_incomplete_report_is_flagged():
    rep = build_report([], [], notes=["OpenVAS did not complete: boom"], nmap_ran=True)
    assert not rep["meta"]["complete"]
    assert "incomplete" in render_html(rep) and "OpenVAS did not complete" in render_markdown(rep)


def test_plainify_replaces_jargon():
    out = plainify("Allows Remote Code Execution and a denial of service via cleartext.")
    assert "remote code execution" not in out.lower() and "knocking the service offline" in out


# ---------------------------------------------------------------- hostile content
PAYLOAD = '<script>alert(1)</script><img src=x onerror=alert(2)>"\'&'


def hostile_report():
    host = Host("10.0.0.9", hostname=PAYLOAD, services=[Service(21, name="ftp", product=PAYLOAD, version="2.3.4")])
    f = Finding("openvas", "10.0.0.9", PAYLOAD, 9.9, port=21, description=PAYLOAD, solution=PAYLOAD, cves=[PAYLOAD])
    return build_report([host], service_findings([host]) + [f], business=PAYLOAD, scope=[PAYLOAD],
                        authorized_by=PAYLOAD, notes=[PAYLOAD], nmap_ran=True, hostnames={"10.0.0.9": PAYLOAD})


def test_html_escapes_everything_and_has_no_script():
    html = render_html(hostile_report())
    assert "<script" not in html.lower().replace("<script>alert(1)</script>", "")  # nothing raw
    assert "<script>" not in html and "<img" not in html and "onerror=alert" not in html.replace("&lt;img src=x onerror=alert(2)&gt;", "")
    assert "&lt;script&gt;" in html
    assert "Content-Security-Policy" in html and "default-src 'none'" in html
    assert not re.search(r"<script|javascript:", html, re.I)


def test_markdown_escapes_structure_breaking_chars():
    out = render_markdown(hostile_report())
    assert "<script>" not in out and "<img" not in out
    assert md("a|b\nc`d") == "a\\|b c\\`d"


def test_json_is_valid_and_ascii():
    text = render_json(hostile_report())
    json.loads(text)
    assert text.isascii()
