"""VulnPipe web dashboard. Reuses the existing CLI and pipeline modules."""
from __future__ import annotations

import hmac
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

import streamlit as st
import streamlit.components.v1 as components

from vulnpipe.analyze import build_report, diff_reports
from vulnpipe.cli import _gather, _run_dir, _scope_filter, _write_outputs
from vulnpipe.nmap_scan import parse_nmap_xml
from vulnpipe.openvas_scan import parse_openvas_xml
from vulnpipe.report import render_diff_markdown
from vulnpipe.safety import (
    AuditLog,
    MAX_XML_BYTES,
    ParseError,
    ScopeError,
    VulnPipeError,
    parse_targets,
    sanitize_text,
    secure_mkdir,
)

ROOT = Path(__file__).resolve().parent
REPORTS = ROOT / "reports"
PASSWORD = os.environ.get("VULNPIPE_WEB_PASSWORD", "")

_MAX_LOGIN_ATTEMPTS = 5
_LOCKOUT_SECONDS = 30
_EXPORT_FILES = [
    ("report.html", "text/html"),
    ("report.md", "text/markdown"),
    ("findings.json", "application/json"),
    ("findings.csv", "text/csv"),
    ("findings.sarif", "application/sarif+json"),
]
_SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]

st.set_page_config(page_title="VulnPipe", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
.block-container {padding-top: 2rem; max-width: 1200px;}
[data-testid="stMetric"] {background: rgba(100,120,150,.08); padding: 14px; border-radius: 12px;}
</style>
""", unsafe_allow_html=True)


def login() -> None:
    if not PASSWORD:
        st.error("Dashboard password is not configured. Set VULNPIPE_WEB_PASSWORD before starting VulnPipe.")
        st.stop()
    if st.session_state.get("authenticated"):
        with st.sidebar:
            st.success("Signed in")
            if st.button("Sign out"):
                st.session_state.authenticated = False
                st.rerun()
        return

    st.title("🛡️ VulnPipe")
    st.caption("Automated Vulnerability Scan & Report Pipeline")

    locked_until = float(st.session_state.get("login_locked_until", 0.0))
    now = time.monotonic()
    if now < locked_until:
        wait_s = int(locked_until - now) + 1
        st.error(f"Too many failed sign-in attempts. Wait {wait_s} seconds and try again.")
        st.stop()

    with st.form("login"):
        entered = st.text_input("Dashboard password", type="password")
        submitted = st.form_submit_button("Sign in", type="primary")
    if submitted:
        if entered and hmac.compare_digest(entered, PASSWORD):
            st.session_state.authenticated = True
            st.session_state.login_attempts = 0
            st.session_state.login_locked_until = 0.0
            st.rerun()
        else:
            attempts = int(st.session_state.get("login_attempts", 0)) + 1
            st.session_state.login_attempts = attempts
            if attempts >= _MAX_LOGIN_ATTEMPTS:
                st.session_state.login_locked_until = time.monotonic() + _LOCKOUT_SECONDS
                st.session_state.login_attempts = 0
                st.error(f"Too many failed attempts. Locked for {_LOCKOUT_SECONDS} seconds.")
            else:
                st.error("Incorrect password.")
    st.stop()


def run_cli(args: list[str], timeout: int = 28800) -> tuple[int, str]:
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    proc = subprocess.run(
        [sys.executable, "-m", "vulnpipe", *args],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout[-30000:]


def report_dirs() -> list[Path]:
    try:
        secure_mkdir(REPORTS)
    except (OSError, VulnPipeError):
        return []
    items: list[tuple[float, Path]] = []
    for p in REPORTS.iterdir():
        try:
            if p.is_dir() and not p.is_symlink():
                items.append((p.stat().st_mtime, p))
        except OSError:
            continue
    items.sort(key=lambda t: t[0], reverse=True)
    return [p for _, p in items]


@st.cache_data(ttl=60, show_spinner=False)
def _nmap_installed() -> bool:
    try:
        return subprocess.run(
            ["nmap", "--version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        ).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def safe_report_file(folder: Path, filename: str) -> Optional[Path]:
    candidate = folder / filename
    try:
        if candidate.is_file() and not candidate.is_symlink() and candidate.resolve().parent == folder.resolve():
            return candidate
    except OSError:
        return None
    return None


def load_report_dict(folder: Path) -> Optional[dict]:
    jf = safe_report_file(folder, "findings.json")
    if not jf:
        return None
    try:
        data = json.loads(jf.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and "issues" in data else None
    except (OSError, json.JSONDecodeError):
        return None


def render_download_row(folder: Path, key_prefix: str) -> None:
    cols = st.columns(len(_EXPORT_FILES))
    for col, (name, mime) in zip(cols, _EXPORT_FILES):
        file = safe_report_file(folder, name)
        with col:
            if file:
                col.download_button(
                    name,
                    file.read_bytes(),
                    file_name=f"{folder.name}-{name}",
                    mime=mime,
                    key=f"{key_prefix}-{name}",
                )
            else:
                col.caption(f"{name}: n/a")


def render_report_summary(rep: dict, key_prefix: str) -> None:
    summary = rep.get("summary", {})
    counts = summary.get("counts", {})
    cols = st.columns(7)
    cols[0].metric("Grade", summary.get("grade", "?"))
    cols[1].metric("Devices", summary.get("devices_found", 0))
    for idx, sev in enumerate(_SEV_ORDER, start=2):
        cols[idx].metric(sev, counts.get(sev, 0))
    if summary.get("grade_text"):
        st.caption(summary["grade_text"])


login()
st.title("🛡️ VulnPipe Security Dashboard")
st.caption("Scan only systems you own or have explicit written permission to test.")

with st.sidebar:
    st.header("Scanner status")
    nmap = _nmap_installed()
    st.write("🟢 Nmap installed" if nmap else "🔴 Nmap not found")
    if os.environ.get("GVM_HOST"):
        st.write(f"🟢 GVM configured: `{os.environ['GVM_HOST']}:{os.environ.get('GVM_PORT') or '9390'}`")
    else:
        st.write("⚪ OpenVAS/GVM not configured (optional)")
        st.caption("Demo reports, Nmap scans, XML imports, and scan diffs work without GVM.")
    st.divider()
    st.caption(f"Saved reports: {len(report_dirs())}")
    st.caption("Use the Demo tab first to verify the dashboard.")

tab_demo, tab_import, tab_scan, tab_reports, tab_compare, tab_aegis, tab_help = st.tabs(
    ["Demo", "Import XML", "New scan", "Reports", "Compare scans", "AegisGraph", "Help"]
)

with tab_demo:
    st.subheader("Try VulnPipe safely")
    st.write("Generate a report from the bundled sample data. This does not scan any network.")
    if st.button("Generate demo report", type="primary", key="demo"):
        with st.spinner("Generating sample report..."):
            try:
                code, output = run_cli(["demo", "--out-dir", str(REPORTS)])
                st.code(output)
                if code == 0:
                    st.success("Demo report generated. Download below or open the Reports tab.")
                    latest = report_dirs()
                    if latest:
                        rep = load_report_dict(latest[0])
                        if rep:
                            render_report_summary(rep, "demo-summary")
                        render_download_row(latest[0], f"demo-dl-{latest[0].name}")
                else:
                    st.error(f"Demo command exited with code {code}.")
            except subprocess.TimeoutExpired:
                st.error("Demo generation timed out.")

with tab_import:
    st.subheader("Build report from existing scan XML")
    st.write("Upload Nmap (`-oX`) and/or OpenVAS XML files to generate and save a plain-English report.")
    with st.form("import_form"):
        nmap_file = st.file_uploader("Nmap XML file", type=["xml"], key="import_nmap")
        openvas_file = st.file_uploader("OpenVAS / GVM XML file", type=["xml"], key="import_openvas")
        import_business = st.text_input("Business / lab name", value="Your business", max_chars=100, key="import_business")
        import_scope = st.text_input("Optional scope filter (comma-separated IP/CIDR)", placeholder="192.168.56.0/24")
        include_info = st.checkbox("Include zero-severity OpenVAS log items", value=False)
        import_submitted = st.form_submit_button("Generate report from XML", type="primary")
    if import_submitted:
        try:
            if not (nmap_file or openvas_file):
                raise ValueError("Upload at least one Nmap or OpenVAS XML file.")
            scope_list = [x.strip() for x in import_scope.split(",") if x.strip()]
            validated_scope = parse_targets(scope_list, allow_public=True, max_hosts=1 << 24) if scope_list else []
            hosts, findings, hostnames, notes = [], [], {}, []
            if nmap_file:
                raw_n = nmap_file.getvalue()
                if len(raw_n) > MAX_XML_BYTES:
                    raise ParseError("Nmap XML exceeds 100 MB safety limit.")
                nres = parse_nmap_xml(raw_n)
                hosts = nres.hosts
                findings += _gather(hosts, nres.findings)
            if openvas_file:
                raw_o = openvas_file.getvalue()
                if len(raw_o) > MAX_XML_BYTES:
                    raise ParseError("OpenVAS XML exceeds 100 MB safety limit.")
                ores = parse_openvas_xml(raw_o, include_info=include_info)
                findings += ores.findings
                hostnames.update(ores.hostnames)
                if ores.skipped_invalid:
                    notes.append(f"{ores.skipped_invalid} OpenVAS result(s) had no valid IP address and were ignored.")
            findings, hosts = _scope_filter(findings, hosts, validated_scope, notes)
            business_name = sanitize_text(import_business, 100) or "Your business"
            rep = build_report(
                hosts,
                findings,
                business=business_name,
                scope=validated_scope,
                profile="imported results",
                notes=notes,
                nmap_ran=bool(nmap_file),
                openvas_ran=bool(openvas_file),
                hostnames=hostnames,
            )
            run_dir = _run_dir(str(REPORTS), "import")
            _write_outputs(run_dir, rep)
            AuditLog(run_dir / "audit.log").record(
                "web_import",
                business=business_name,
                nmap=bool(nmap_file),
                openvas=bool(openvas_file),
                grade=rep["summary"]["grade"],
            )
            st.success(f"Report saved as `{run_dir.name}` — Grade {rep['summary']['grade']}: {rep['summary']['grade_text']}")
            render_report_summary(rep, f"import-summary-{run_dir.name}")
            render_download_row(run_dir, f"import-dl-{run_dir.name}")
        except (ValueError, ParseError, ScopeError, VulnPipeError) as exc:
            st.error(str(exc))

with tab_scan:
    st.subheader("Start an authorised lab scan")
    st.warning("Only enter private lab IP addresses/CIDR ranges for this web interface. Public targets are intentionally disabled.")
    with st.form("scan_form"):
        target_text = st.text_input("Target IP or CIDR", placeholder="192.168.56.0/24", help="Use comma-separated targets if needed. No hostnames.")
        operator = st.text_input("Authorised by", placeholder="Your name", max_chars=80)
        business = st.text_input("Business / lab name", value="My Security Lab", max_chars=100)
        profile = st.selectbox("Scan profile", ["quick", "standard", "full", "vuln"], index=1)
        run_openvas = st.checkbox("Run OpenVAS / Greenbone too", value=bool(os.environ.get("GVM_HOST")))
        consent = st.checkbox("I own these systems or have explicit written permission to scan them.")
        submitted = st.form_submit_button("Start vulnerability scan", type="primary")
    if submitted:
        try:
            targets = [x.strip() for x in target_text.split(",") if x.strip()]
            if not targets:
                raise ValueError("Enter at least one target IP or CIDR.")
            clean_operator = sanitize_text(operator, 80)
            if len(clean_operator) < 2:
                raise ValueError("Enter the name of the person who authorised this scan.")
            if not consent:
                raise ValueError("Confirm written authorisation before scanning.")
            if len(targets) > 8:
                raise ValueError("Maximum 8 target entries per request.")
            targets = parse_targets(targets, allow_public=False, max_hosts=256)
            if run_openvas and not os.environ.get("GVM_HOST"):
                raise ValueError("OpenVAS was selected but GVM_HOST is not configured. Configure Greenbone first or uncheck OpenVAS.")
            clean_business = sanitize_text(business, 100) or "My Security Lab"
            command = [
                "scan", *targets,
                "--authorized-by", clean_operator,
                "--business-name", clean_business,
                "--profile", profile,
                "--yes",
                "--max-hosts", "256",
                "--out-dir", str(REPORTS),
            ]
            if not run_openvas:
                command.append("--skip-openvas")
            with st.spinner("Scanning is running. This may take a long time; keep this page open..."):
                code, output = run_cli(command)
            st.code(output)
            if code in (0, 1):
                st.success("Scan finished and report files were generated. Check the Reports tab.")
            else:
                st.error(f"Scan did not complete successfully (exit code {code}). Review the output above.")
        except (ValueError, OSError, ScopeError) as exc:
            st.error(str(exc))
        except subprocess.TimeoutExpired:
            st.error("Scan exceeded the dashboard's 8-hour execution limit.")

with tab_reports:
    st.subheader("Generated reports")
    folders = report_dirs()
    if not folders:
        st.info("No reports yet. Generate a demo report, import XML, or run an authorised scan.")
    for folder in folders[:30]:
        rep = load_report_dict(folder)
        label = folder.name
        if rep:
            s = rep.get("summary", {})
            label = f"{folder.name}  —  Grade {s.get('grade', '?')}  ({s.get('total_issues', 0)} issues)"
        with st.expander(label, expanded=(folder == folders[0])):
            if rep:
                render_report_summary(rep, f"rep-summary-{folder.name}")
                filter_col1, filter_col2 = st.columns([2, 1])
                query = filter_col1.text_input("Filter findings", placeholder="Search title, host, or CVE", key=f"q-{folder.name}")
                sev_filter = filter_col2.multiselect("Severity", _SEV_ORDER, default=_SEV_ORDER, key=f"sev-{folder.name}")
                rows = []
                q_low = query.strip().lower()
                for issue in rep.get("issues", []):
                    if issue.get("severity") not in sev_filter:
                        continue
                    hosts_str = ", ".join(
                        f"{a.get('host')}:{a.get('port')}" if a.get("port") else str(a.get("host"))
                        for a in issue.get("affected", [])
                    )
                    cves_str = ", ".join(issue.get("cves", []))
                    haystack = f"{issue.get('title', '')} {hosts_str} {cves_str}".lower()
                    if q_low and q_low not in haystack:
                        continue
                    rows.append({
                        "ID": issue.get("id"),
                        "Severity": issue.get("severity"),
                        "CVSS": issue.get("cvss"),
                        "Title": issue.get("title"),
                        "Affected": hosts_str,
                        "CVEs": cves_str or "-",
                        "Fix within": issue.get("urgency"),
                    })
                if rows:
                    st.dataframe(rows, use_container_width=True, hide_index=True)
                else:
                    st.caption("No findings match the current filter.")
            render_download_row(folder, f"dl-{folder.name}")
            html_file = safe_report_file(folder, "report.html")
            if html_file and st.checkbox("Preview HTML report", key=f"preview-{folder.name}"):
                components.html(html_file.read_text(encoding="utf-8"), height=650, scrolling=True)
            audit = safe_report_file(folder, "audit.log")
            if audit:
                st.caption("Audit log is stored on the server and is not exposed as a public download.")

with tab_compare:
    st.subheader("Compare two scans (diff & trends)")
    st.write("Track new, resolved, and changed findings between two `findings.json` reports.")
    folders = report_dirs()
    saved_names = [f.name for f in folders if safe_report_file(f, "findings.json")]

    base_rep = curr_rep = None
    if len(saved_names) >= 2:
        c1, c2 = st.columns(2)
        base_name = c1.selectbox("Baseline (older) report", saved_names, index=1, key="diff_base")
        curr_name = c2.selectbox("Current (newer) report", saved_names, index=0, key="diff_curr")
        if st.button("Compare selected reports", type="primary", key="diff_saved_btn"):
            base_rep = load_report_dict(REPORTS / base_name)
            curr_rep = load_report_dict(REPORTS / curr_name)
    else:
        st.info("Generate or import at least two reports to compare saved runs, or upload two `findings.json` files below.")

    with st.expander("Or upload two findings.json files"):
        u1, u2 = st.columns(2)
        up_base = u1.file_uploader("Baseline findings.json", type=["json"], key="diff_up_base")
        up_curr = u2.file_uploader("Current findings.json", type=["json"], key="diff_up_curr")
        if st.button("Compare uploaded files", key="diff_upload_btn"):
            try:
                if not (up_base and up_curr):
                    raise ValueError("Upload both a baseline and current findings.json file.")
                base_rep = json.loads(up_base.getvalue().decode("utf-8"))
                curr_rep = json.loads(up_curr.getvalue().decode("utf-8"))
                if not (isinstance(base_rep, dict) and "issues" in base_rep and isinstance(curr_rep, dict) and "issues" in curr_rep):
                    raise ValueError("Both files must be valid VulnPipe findings.json reports.")
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                st.error(str(exc))
                base_rep = curr_rep = None

    if base_rep and curr_rep:
        diff = diff_reports(base_rep, curr_rep)
        ds = diff["summary"]
        st.success(f"Grade: {diff['grade_before']} → {diff['grade_after']} ({diff['trend']})")
        mc = st.columns(6)
        mc[0].metric("New", ds["new"])
        mc[1].metric("Resolved", ds["resolved"])
        mc[2].metric("Severity changed", ds["severity_changed"])
        mc[3].metric("Unchanged", ds["unchanged"])
        mc[4].metric("New hosts", ds["new_hosts"])
        mc[5].metric("Removed hosts", ds["removed_hosts"])

        if diff["new_findings"]:
            st.markdown("#### New findings")
            st.dataframe(diff["new_findings"], use_container_width=True, hide_index=True)
        if diff["resolved_findings"]:
            st.markdown("#### Resolved findings")
            st.dataframe(diff["resolved_findings"], use_container_width=True, hide_index=True)
        if diff["severity_changes"]:
            st.markdown("#### Severity changes")
            st.dataframe(diff["severity_changes"], use_container_width=True, hide_index=True)

        dcols = st.columns(2)
        dcols[0].download_button(
            "Download diff.md",
            render_diff_markdown(diff).encode("utf-8"),
            file_name="vulnpipe-diff.md",
            mime="text/markdown",
            key="dl-diff-md",
        )
        dcols[1].download_button(
            "Download diff.json",
            json.dumps(diff, indent=2, ensure_ascii=True).encode("utf-8"),
            file_name="vulnpipe-diff.json",
            mime="application/json",
            key="dl-diff-json",
        )

with tab_aegis:
    st.subheader("AegisGraph — Attack-Path & Choke-Point Engine")
    st.write(
        "Correlate VulnPipe findings with container scans (Trivy), IAM/network topology, and CISA KEV/EPSS intel "
        "to find the smallest set of fixes that breaks every path to your crown jewels."
    )
    if st.button("Run AegisGraph end-to-end demo", type="primary", key="aegis_demo_btn"):
        with st.spinner("Building attack graph, enriching KEV/EPSS, optimizing choke points..."):
            try:
                code, output = run_cli(["aegis", "demo", "--out-dir", str(REPORTS)])
                st.code(output)
                if code == 0:
                    st.success("AegisGraph demo completed! Review saved run below.")
                else:
                    st.error(f"AegisGraph exited with code {code}.")
            except subprocess.TimeoutExpired:
                st.error("AegisGraph demo timed out.")

    aegis_folders = [f for f in report_dirs() if safe_report_file(f, "aegis_report.json")]
    if not aegis_folders:
        st.info("No AegisGraph runs yet. Click the button above or run `python -m vulnpipe aegis demo`.")
    for folder in aegis_folders[:10]:
        aj = safe_report_file(folder, "aegis_report.json")
        try:
            arep = json.loads(aj.read_text(encoding="utf-8")) if aj else None
        except (OSError, json.JSONDecodeError):
            arep = None
        if not arep:
            continue
        asum = arep.get("summary", {})
        abench = arep.get("benchmark", {})
        with st.expander(
            f"{folder.name}  —  {asum.get('attack_paths', 0)} paths  |  "
            f"{abench.get('aegis_steps_to_zero', 0)} vs {abench.get('naive_cvss_steps_to_zero', 0)} fixes",
            expanded=(folder == aegis_folders[0]),
        ):
            kc = st.columns(5)
            kc[0].metric("Attack Paths", asum.get("attack_paths", 0))
            kc[1].metric("Crown Jewels Exposed", f"{asum.get('exposed_crown_jewels', 0)}/{asum.get('crown_jewels', 0)}")
            kc[2].metric("Patch Reduction", f"{abench.get('patch_reduction_pct', 0)}%")
            kc[3].metric("Noise Filtered", f"{abench.get('noise_reduction_pct', 0)}%")
            kc[4].metric("KEV Findings", asum.get("kev_findings", 0))
            if arep.get("choke_points"):
                st.markdown("#### Priority Choke Points")
                st.dataframe(arep["choke_points"], use_container_width=True, hide_index=True)
            if arep.get("attack_paths"):
                st.markdown("#### Attack Paths")
                st.dataframe(
                    [
                        {
                            "ID": p["id"],
                            "Status": p["validation_status"],
                            "Risk": p["risk_score"],
                            "Hops": p["hops"],
                            "KEV": "YES" if p.get("has_kev") else "no",
                            "Path": p["signature"],
                        }
                        for p in arep["attack_paths"]
                    ],
                    use_container_width=True,
                    hide_index=True,
                )
            dfiles = [
                ("aegis_report.html", "text/html"),
                ("aegis_report.md", "text/markdown"),
                ("aegis_report.json", "application/json"),
                ("aegis_graph.cypher", "text/plain"),
                ("aegis_diff_proof.json", "application/json"),
            ]
            dcols = st.columns(len(dfiles))
            for dcol, (fname, mime) in zip(dcols, dfiles):
                fpath = safe_report_file(folder, fname)
                with dcol:
                    if fpath:
                        dcol.download_button(fname, fpath.read_bytes(), file_name=f"{folder.name}-{fname}", mime=mime, key=f"ag-{folder.name}-{fname}")
                    else:
                        dcol.caption(f"{fname}: n/a")
            ah_file = safe_report_file(folder, "aegis_report.html")
            if ah_file and st.checkbox("Preview AegisGraph HTML report", key=f"ag-prev-{folder.name}"):
                components.html(ah_file.read_text(encoding="utf-8"), height=680, scrolling=True)

with tab_help:
    st.subheader("Deployment notes")
    st.markdown("""
- **Demo** creates a report from bundled sample data without scanning.
- **Import XML** parses uploaded Nmap/OpenVAS XML files and saves the report to `reports/` so it can be viewed, exported, and compared later.
- **Exports**: every report generates `report.html`, `report.md`, `findings.json`, `findings.csv` (spreadsheet/formula-safe), and `findings.sarif` (SARIF 2.1.0 for code/security tooling).
- **Compare scans** diffs any two `findings.json` reports per `(title, host, port, proto)` to surface new, resolved, and severity-changed issues.
- **Nmap** runs inside the deployment container. Docker needs `NET_RAW` and `NET_ADMIN` capabilities.
- **OpenVAS** requires a separately running Greenbone Community Edition/GVM service. Set `GVM_HOST`, `GVM_PORT`, `GVM_USERNAME`, and `GVM_PASSWORD` in the server environment.
- Reports are stored in the persistent `reports/` directory. Back it up and restrict server access.
- Do not expose the Streamlit port directly to the public internet. Put it behind HTTPS and a reverse proxy.
- This dashboard limits targets to private/loopback IP ranges and 256 addresses per scan. Never disable these safeguards for convenience.
""")
