import csv
import io
import json
from pathlib import Path

from vulnpipe.analyze import build_report, diff_reports
from vulnpipe.cli import main
from vulnpipe.knowledge import eol_findings, service_findings
from vulnpipe.models import Finding, Host, Service
from vulnpipe.openvas_scan import parse_openvas_xml
from vulnpipe.report import render_csv, render_diff_markdown, render_sarif
from vulnpipe.safety import AuditLog


def test_openvas_does_not_duplicate_summary_when_description_missing():
    xml = """<report><results>
    <result><name>Test issue</name><host>10.0.0.1</host><port>80/tcp</port><severity>5.0</severity>
      <nvt oid="1.2.3.4.5"><tags>summary=Only one summary line.</tags></nvt></result>
    </results></report>"""
    res = parse_openvas_xml(xml)
    assert len(res.findings) == 1
    assert res.findings[0].description.count("Only one summary line.") == 1


def test_audit_log_strips_extended_secret_keys(tmp_path):
    log = AuditLog(tmp_path / "audit.log")
    log.record(
        "auth",
        gvm_password="secret1",
        authorization="Bearer xyz",
        **{"api-key": "k123"},
        operator="Jane",
    )
    text = (tmp_path / "audit.log").read_text(encoding="utf-8")
    for bad in ("secret1", "Bearer xyz", "k123"):
        assert bad not in text
    assert "Jane" in text


def test_new_service_and_eol_detection_rules():
    hosts = [
        Host(
            "10.0.0.10",
            services=[
                Service(161, proto="udp", name="snmp"),
                Service(389, name="ldap"),
                Service(873, name="rsync"),
                Service(5984, name="couchdb"),
                Service(6443, name="kubernetes"),
                Service(9090, name="prometheus"),
                Service(9200, name="elasticsearch"),
                Service(10250, name="kubelet"),
            ],
        ),
        Host(
            "10.0.0.11",
            services=[
                Service(80, name="http", product="nginx", version="1.20.1"),
                Service(443, name="https", product="PHP", version="7.4.33"),
                Service(5432, name="postgresql", product="PostgreSQL", version="11.5"),
                Service(8080, name="http", product="Apache Tomcat", version="8.5.1"),
                Service(445, name="microsoft-ds", product="Samba", version="4.12.0"),
            ],
        ),
    ]
    svc_keys = {f.key for f in service_findings(hosts)}
    assert {
        "svc-snmp", "svc-ldap", "svc-rsync", "svc-couchdb",
        "svc-k8s-api", "svc-prometheus", "svc-elasticsearch", "svc-kubelet",
    } <= svc_keys

    eol_keys = {f.key for f in eol_findings(hosts)}
    assert {"sw-nginx-old", "sw-php-old", "sw-postgres-old", "sw-tomcat-old", "sw-samba-old"} <= eol_keys

    modern = [
        Host(
            "10.0.0.12",
            services=[
                Service(80, name="http", product="nginx", version="1.26.2"),
                Service(443, name="https", product="PHP", version="8.3.1"),
                Service(5432, name="postgresql", product="PostgreSQL", version="16.1"),
                Service(8080, name="http", product="Apache Tomcat", version="10.1.5"),
                Service(445, name="microsoft-ds", product="Samba", version="4.20.0"),
            ],
        )
    ]
    assert eol_findings(modern) == []


def test_csv_export_neutralises_formula_injection():
    host = Host("10.0.0.5")
    f = Finding("openvas", "10.0.0.5", "=CMD|' /C calc'!A0", 8.0, port=80, what="+SUM(1,2)", fix="@evil")
    rep = build_report([host], [f], nmap_ran=True)
    text = render_csv(rep)
    rows = list(csv.DictReader(io.StringIO(text)))
    assert len(rows) == 1
    assert rows[0]["Title"].startswith("'=")
    assert rows[0]["What We Found"].startswith("'+")
    assert rows[0]["What To Do"].startswith("'@")


def test_sarif_export_is_valid_2_1_0():
    host = Host("10.0.0.5")
    f = Finding("openvas", "10.0.0.5", "Exposed Redis", 9.8, port=6379, cves=["CVE-2022-0543"])
    rep = build_report([host], [f], nmap_ran=True)
    data = json.loads(render_sarif(rep))
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "vulnpipe"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert len(run["results"]) == 1
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "tcp://10.0.0.5:6379"


def test_diff_reports_tracks_new_resolved_and_severity_changes():
    base = build_report(
        [Host("10.0.0.1"), Host("10.0.0.2")],
        [
            Finding("nmap", "10.0.0.1", "Telnet open", 9.8, port=23, key="telnet"),
            Finding("nmap", "10.0.0.2", "Telnet open", 9.8, port=23, key="telnet"),
            Finding("openvas", "10.0.0.1", "Weak TLS", 5.0, port=443, key="tls"),
        ],
        nmap_ran=True,
    )
    curr = build_report(
        [Host("10.0.0.1"), Host("10.0.0.3")],
        [
            Finding("nmap", "10.0.0.1", "Telnet open", 9.8, port=23, key="telnet"),
            Finding("nmap", "10.0.0.3", "Redis open", 9.8, port=6379, key="redis"),
            Finding("openvas", "10.0.0.1", "Weak TLS", 7.5, port=443, key="tls"),
        ],
        nmap_ran=True,
    )
    diff = diff_reports(base, curr)
    assert diff["summary"]["new"] == 1
    assert diff["summary"]["resolved"] == 1
    assert diff["summary"]["severity_changed"] == 1
    assert diff["summary"]["unchanged"] == 1
    assert diff["new_hosts"] == ["10.0.0.3"]
    assert diff["removed_hosts"] == ["10.0.0.2"]
    md = render_diff_markdown(diff)
    assert "Redis open" in md and "Weak TLS" in md and "Telnet open" in md


def test_cli_demo_writes_csv_and_sarif_and_diff_works(tmp_path):
    assert main(["demo", "--out-dir", str(tmp_path / "r1")]) == 0
    assert main(["demo", "--out-dir", str(tmp_path / "r2")]) == 0
    r1 = next((tmp_path / "r1").iterdir())
    r2 = next((tmp_path / "r2").iterdir())
    for name in ("report.html", "report.md", "findings.json", "findings.csv", "findings.sarif"):
        assert (r1 / name).is_file()
    out_diff = tmp_path / "diff_out"
    assert main(["diff", str(r1 / "findings.json"), str(r2 / "findings.json"), "--out-dir", str(out_diff)]) == 0
    assert (out_diff / "diff.md").is_file()
    assert (out_diff / "diff.json").is_file()
    diff_data = json.loads((out_diff / "diff.json").read_text(encoding="utf-8"))
    assert diff_data["summary"]["new"] == 0 and diff_data["summary"]["resolved"] == 0
