import os
import subprocess
import sys
import types
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from vulnpipe import nmap_scan
from vulnpipe.nmap_scan import build_command, parse_nmap_xml, run_nmap
from vulnpipe.openvas_scan import GvmSettings, parse_openvas_xml, scan_with_openvas
from vulnpipe.safety import ParseError, ScanError

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


# ------------------------------------------------------------------ nmap
def test_nmap_command_is_safe():
    argv = build_command(["10.0.0.0/30", "10.0.1.5"], "/tmp/o.xml", is_root=False)
    assert argv[0] == "nmap" and "-sT" in argv and "-sS" not in argv
    assert argv[argv.index("--") + 1:] == ["10.0.0.0/30", "10.0.1.5"]
    assert "-O" not in build_command(["10.0.0.1"], "x", os_detect=True, is_root=False)
    assert "-sS" in build_command(["10.0.0.1"], "x", is_root=True)
    assert "-Pn" in build_command(["10.0.0.1"], "x", no_ping=True, is_root=False)


@pytest.mark.parametrize("kwargs", [{"profile": "nope"}, {"max_rate": 0}, {"max_rate": 10**6}, {"host_timeout": "1; id"}])
def test_nmap_rejects_bad_options(kwargs):
    with pytest.raises(ScanError):
        build_command(["10.0.0.1"], "x", **kwargs)


def test_vuln_profile_never_uses_intrusive_scripts():
    argv = build_command(["10.0.0.1"], "x", profile="vuln", is_root=False)
    assert argv[argv.index("--script") + 1] == "vuln and safe"


def test_parse_nmap_sample():
    res = parse_nmap_xml((SAMPLES / "nmap_sample.xml").read_bytes())
    assert [h.address for h in res.hosts] == ["192.168.56.1", "192.168.56.20", "192.168.56.30", "192.168.56.40", "192.168.56.50"]
    fs = next(h for h in res.hosts if h.address.endswith(".20"))
    assert {s.port for s in fs.services} >= {21, 22, 23, 80, 445, 3306}
    assert fs.hostname == "fileserver.lan"


def test_parse_nmap_rejects_wrong_or_hostile_input():
    with pytest.raises(ParseError):
        parse_nmap_xml("<other/>")
    with pytest.raises(ParseError):
        parse_nmap_xml('<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun>&x;</nmaprun>')


def test_parse_nmap_skips_garbage_hosts_and_ports():
    xml = """<nmaprun><host><status state="up"/><address addr="not-an-ip" addrtype="ipv4"/></host>
    <host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
    <port protocol="tcp" portid="99999"><state state="open"/></port>
    <port protocol="tcp" portid="abc"><state state="open"/></port>
    <port protocol="tcp" portid="22"><state state="closed"/></port>
    <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>"""
    res = parse_nmap_xml(xml)
    assert len(res.hosts) == 1 and [s.port for s in res.hosts[0].services] == [80]


def test_nse_script_findings():
    xml = """<nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/><ports>
    <port protocol="tcp" portid="443"><state state="open"/><service name="https"/>
    <script id="ssl-heartbleed" output="
  VULNERABLE:
  The Heartbleed Bug
    State: VULNERABLE
    Risk factor: High
    IDs:  CVE:CVE-2014-0160"/>
    <script id="ssl-poodle" output="  NOT VULNERABLE"/></port></ports></host></nmaprun>"""
    res = parse_nmap_xml(xml)
    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.cves == ["CVE-2014-0160"] and f.cvss == 7.5 and f.port == 443


def test_run_nmap_with_fake_runner(tmp_path):
    sample = (SAMPLES / "nmap_sample.xml").read_bytes()

    def fake(argv, timeout):
        Path(argv[argv.index("-oX") + 1]).write_bytes(sample)
        return subprocess.CompletedProcess(argv, 0, "", "")

    res, raw = run_nmap(["192.168.56.0/24"], tmp_path, runner=fake)
    assert len(res.hosts) == 5 and raw == sample
    if os.name != "nt":
        assert oct((tmp_path / "nmap.xml").stat().st_mode & 0o777) == "0o600"

    def failing(argv, timeout):
        return subprocess.CompletedProcess(argv, 1, "", "permission denied\x1b[31m")

    with pytest.raises(ScanError) as e:
        run_nmap(["192.168.56.1"], tmp_path, runner=failing)
    assert "\x1b" not in str(e.value)

    def no_output(argv, timeout):
        return subprocess.CompletedProcess(argv, 0, "", "")

    (tmp_path / "nmap.xml").unlink()
    with pytest.raises(ScanError):
        run_nmap(["192.168.56.1"], tmp_path, runner=no_output)


# ------------------------------------------------------------------ openvas parse
def test_parse_openvas_sample():
    res = parse_openvas_xml((SAMPLES / "openvas_sample.xml").read_bytes())
    assert len(res.findings) == 9 and res.skipped_info == 1  # the 'Log' result is dropped
    ms17 = next(f for f in res.findings if "MS17-010" in f.title)
    assert ms17.host == "192.168.56.30" and ms17.port == 445 and ms17.cvss == 9.3
    assert ms17.cves == ["CVE-2017-0143", "CVE-2017-0144"] and ms17.confidence == 95
    general = next(f for f in res.findings if "Timestamps" in f.title)
    assert general.port is None
    assert res.hostnames["192.168.56.20"] == "fileserver.lan"
    assert len(parse_openvas_xml((SAMPLES / "openvas_sample.xml").read_bytes(), include_info=True).findings) == 10


def test_parse_openvas_computes_score_from_vector_and_survives_junk():
    xml = """<report><results>
    <result><name>A</name><host>10.0.0.1</host><port>22/tcp</port>
      <nvt oid="1.2.3.4.5"><tags>cvss_base_vector=CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</tags></nvt></result>
    <result><name>B</name><host>not-an-ip</host><severity>9</severity></result>
    <result><name>C</name><host>10.0.0.2</host><severity>NaN</severity><port>99999/tcp</port>
      <nvt oid="bad oid!"><refs><ref type="cve" id="CVE-2020-1234"/><ref type="cve" id="evil"/></refs></nvt></result>
    <result><name>D</name><host>10.0.0.3</host><severity>99</severity><qod><value>abc</value></qod></result>
    </results></report>"""
    res = parse_openvas_xml(xml)
    by = {f.title: f for f in res.findings}
    assert by["A"].cvss == 9.8
    assert "B" not in by and res.skipped_invalid == 1
    assert "C" not in by  # NaN -> 0 -> dropped as info
    assert by["D"].cvss == 10.0 and by["D"].confidence == 100


def test_parse_openvas_rejects_non_report():
    with pytest.raises(ParseError):
        parse_openvas_xml("<html><body/></html>")


# ------------------------------------------------------------------ openvas driver (fake python-gvm)
class FakeGmp:
    instances = []
    statuses = ["Requested", "Running", "Done"]
    fail_login = False

    def __init__(self, connection, transform=None):
        self.calls = []
        FakeGmp.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def authenticate(self, u, p):
        if FakeGmp.fail_login:
            raise RuntimeError("bad credentials")
        self.calls.append("auth")

    def create_target(self, name, hosts, port_list_id=None, **kw):
        self.calls.append(("create_target", tuple(hosts)))
        return ET.fromstring('<create_target_response id="T1"/>')

    def create_task(self, name, config_id, target_id, scanner_id, **kw):
        self.calls.append("create_task")
        return ET.fromstring('<create_task_response id="K1"/>')

    def start_task(self, task_id):
        self.calls.append("start")
        return ET.fromstring("<start_task_response><report_id>R1</report_id></start_task_response>")

    def get_task(self, task_id):
        status = FakeGmp.statuses.pop(0) if len(FakeGmp.statuses) > 1 else FakeGmp.statuses[0]
        return ET.fromstring(
            f'<get_tasks_response><task id="K1"><status>{status}</status><progress>50</progress>'
            '<last_report><report id="R1"/></last_report></task></get_tasks_response>'
        )

    def get_report(self, report_id, **kw):
        self.calls.append(("get_report", report_id, kw["filter_string"]))
        return ET.fromstring((SAMPLES / "openvas_sample.xml").read_text())

    def stop_task(self, task_id):
        self.calls.append("stop")

    def delete_task(self, task_id, ultimate=False):
        self.calls.append(("delete_task", task_id))

    def delete_target(self, target_id, ultimate=False):
        self.calls.append(("delete_target", target_id))


@pytest.fixture
def fake_gvm(monkeypatch):
    FakeGmp.instances = []
    FakeGmp.statuses = ["Requested", "Running", "Done"]
    FakeGmp.fail_login = False
    mods = {
        "gvm": types.ModuleType("gvm"),
        "gvm.connections": types.ModuleType("gvm.connections"),
        "gvm.protocols": types.ModuleType("gvm.protocols"),
        "gvm.protocols.gmp": types.ModuleType("gvm.protocols.gmp"),
        "gvm.transforms": types.ModuleType("gvm.transforms"),
    }
    mods["gvm.connections"].UnixSocketConnection = lambda path: object()
    mods["gvm.connections"].TLSConnection = lambda hostname, port: object()
    mods["gvm.protocols.gmp"].Gmp = FakeGmp
    mods["gvm.transforms"].EtreeCheckCommandTransform = object
    for k, v in mods.items():
        monkeypatch.setitem(sys.modules, k, v)


SETTINGS = GvmSettings(username="admin", password="pw")


def test_openvas_happy_path_cleans_up(fake_gvm):
    data = scan_with_openvas(["192.168.56.0/24"], SETTINGS, name="t", sleep=lambda s: None)
    assert b"MS17-010" in data
    all_calls = [c for inst in FakeGmp.instances for c in inst.calls]
    assert ("delete_task", "K1") in all_calls and ("delete_target", "T1") in all_calls
    report_call = next(c for c in all_calls if isinstance(c, tuple) and c[0] == "get_report")
    assert "min_qod=70" in report_call[2]


def test_openvas_failure_status_still_cleans_up(fake_gvm):
    FakeGmp.statuses = ["Running", "Interrupted"]
    with pytest.raises(ScanError, match="Interrupted"):
        scan_with_openvas(["10.0.0.1"], SETTINGS, name="t", sleep=lambda s: None)
    all_calls = [c for inst in FakeGmp.instances for c in inst.calls]
    assert ("delete_task", "K1") in all_calls and ("delete_target", "T1") in all_calls


def test_openvas_timeout_cleans_up(fake_gvm):
    FakeGmp.statuses = ["Running"]
    with pytest.raises(ScanError, match="did not finish"):
        scan_with_openvas(["10.0.0.1"], SETTINGS, name="t", timeout_s=0, sleep=lambda s: None)
    assert any(("delete_task", "K1") in inst.calls for inst in FakeGmp.instances)


def test_openvas_keyboard_interrupt_cleans_up(fake_gvm):
    def boom(_):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        scan_with_openvas(["10.0.0.1"], SETTINGS, name="t", sleep=boom)
    assert any("stop" in inst.calls and ("delete_target", "T1") in inst.calls for inst in FakeGmp.instances)


def test_openvas_bad_login_and_missing_credentials(fake_gvm):
    FakeGmp.fail_login = True
    with pytest.raises(ScanError, match="login failed"):
        scan_with_openvas(["10.0.0.1"], SETTINGS, name="t", sleep=lambda s: None)
    with pytest.raises(ScanError, match="credentials"):
        scan_with_openvas(["10.0.0.1"], GvmSettings(), name="t")


def test_openvas_library_missing(monkeypatch):
    for k in ("gvm", "gvm.connections", "gvm.protocols", "gvm.protocols.gmp", "gvm.transforms"):
        monkeypatch.setitem(sys.modules, k, None)  # forces ImportError
    with pytest.raises(ScanError, match="python-gvm"):
        scan_with_openvas(["10.0.0.1"], SETTINGS, name="t")


def test_password_never_in_repr():
    assert "pw-secret" not in repr(GvmSettings(username="a", password="pw-secret"))
