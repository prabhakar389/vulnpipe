"""VulnPipe web dashboard. Runs the existing CLI; does not reimplement scanners."""
from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parent
REPORTS = ROOT / "reports"
PASSWORD = os.environ.get("VULNPIPE_WEB_PASSWORD", "")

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
    with st.form("login"):
        entered = st.text_input("Dashboard password", type="password")
        submitted = st.form_submit_button("Sign in", type="primary")
    if submitted:
        if entered and entered == PASSWORD:
            st.session_state.authenticated = True
            st.rerun()
        else:
            st.error("Incorrect password.")
    st.stop()


def run_cli(args: list[str], timeout: int = 28800) -> tuple[int, str]:
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    proc = subprocess.run(
        [sys.executable, "-m", "vulnpipe", *args], cwd=ROOT, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        timeout=timeout, check=False,
    )
    return proc.returncode, proc.stdout[-30000:]


def report_dirs() -> list[Path]:
    REPORTS.mkdir(exist_ok=True)
    return sorted((p for p in REPORTS.iterdir() if p.is_dir() and not p.is_symlink()),
                  key=lambda p: p.stat().st_mtime, reverse=True)


def safe_report_file(folder: Path, filename: str) -> Path | None:
    candidate = folder / filename
    if candidate.is_file() and not candidate.is_symlink() and candidate.resolve().parent == folder.resolve():
        return candidate
    return None


login()
st.title("🛡️ VulnPipe Security Dashboard")
st.caption("Scan only systems you own or have explicit written permission to test.")

with st.sidebar:
    st.header("Scanner status")
    nmap = subprocess.run(["nmap", "--version"], capture_output=True, text=True).returncode == 0
    st.write("🟢 Nmap installed" if nmap else "🔴 Nmap not found")
    if os.environ.get("GVM_HOST"):
        st.write(f"GVM endpoint configured: `{os.environ['GVM_HOST']}:{os.environ.get('GVM_PORT', '9390')}`")
    else:
        st.warning("GVM_HOST is not configured. OpenVAS scans will not connect until GVM is configured.")
    st.caption("Use the Demo Report first to verify the dashboard.")

tab_demo, tab_scan, tab_reports, tab_help = st.tabs(["Demo", "New scan", "Reports", "Help"])

with tab_demo:
    st.subheader("Try VulnPipe safely")
    st.write("Generate a report from the bundled sample data. This does not scan any network.")
    if st.button("Generate demo report", type="primary", key="demo"):
        with st.spinner("Generating sample report..."):
            try:
                code, output = run_cli(["demo", "--out-dir", str(REPORTS)])
                st.code(output)
                if code == 0:
                    st.success("Demo report generated. Open the Reports tab.")
                else:
                    st.error(f"Demo command exited with code {code}.")
            except subprocess.TimeoutExpired:
                st.error("Demo generation timed out.")

with tab_scan:
    st.subheader("Start an authorised lab scan")
    st.warning("Only enter private lab IP addresses/CIDR ranges for this web interface. Public targets are intentionally disabled.")
    with st.form("scan_form"):
        target_text = st.text_input("Target IP or CIDR", placeholder="192.168.56.0/24", help="Use comma-separated targets if needed. No hostnames.")
        operator = st.text_input("Authorised by", placeholder="Your name")
        business = st.text_input("Business / lab name", value="My Security Lab")
        profile = st.selectbox("Scan profile", ["quick", "standard", "full", "vuln"], index=1)
        run_openvas = st.checkbox("Run OpenVAS / Greenbone too", value=bool(os.environ.get("GVM_HOST")))
        consent = st.checkbox("I own these systems or have explicit written permission to scan them.")
        submitted = st.form_submit_button("Start vulnerability scan", type="primary")
    if submitted:
        try:
            targets = [x.strip() for x in target_text.split(",") if x.strip()]
            if not targets:
                raise ValueError("Enter at least one target IP or CIDR.")
            if not operator.strip():
                raise ValueError("Enter the name of the person who authorised this scan.")
            if not consent:
                raise ValueError("Confirm written authorisation before scanning.")
            if len(targets) > 8:
                raise ValueError("Maximum 8 target entries per request.")
            total = 0
            for target in targets:
                if not re.fullmatch(r"[0-9A-Fa-f:./]+", target):
                    raise ValueError(f"Invalid target format: {target}")
                network = ipaddress.ip_network(target, strict=False)
                if not (network.is_private or network.is_loopback):
                    raise ValueError(f"Only private/loopback targets are allowed: {target}")
                if network.num_addresses > 256:
                    raise ValueError("Each network must contain no more than 256 addresses.")
                total += network.num_addresses
            if total > 256:
                raise ValueError("Combined target size exceeds 256 addresses.")
            if run_openvas and not os.environ.get("GVM_HOST"):
                raise ValueError("OpenVAS was selected but GVM_HOST is not configured. Configure Greenbone first or uncheck OpenVAS.")
            command = ["scan", *targets, "--authorized-by", operator.strip(), "--business-name", business.strip() or "My Security Lab",
                       "--profile", profile, "--yes", "--max-hosts", "256", "--out-dir", str(REPORTS)]
            if not run_openvas:
                command.append("--skip-openvas")
            with st.spinner("Scanning is running. This may take a long time; keep this page open..."):
                code, output = run_cli(command)
            st.code(output)
            if code in (0, 1):
                st.success("Scan finished and report files were generated. Check the Reports tab.")
            else:
                st.error(f"Scan did not complete successfully (exit code {code}). Review the output above.")
        except (ValueError, OSError) as exc:
            st.error(str(exc))
        except subprocess.TimeoutExpired:
            st.error("Scan exceeded the dashboard's 8-hour execution limit.")

with tab_reports:
    st.subheader("Generated reports")
    folders = report_dirs()
    if not folders:
        st.info("No reports yet. Generate a demo report or run an authorised scan.")
    for folder in folders[:30]:
        with st.expander(folder.name, expanded=(folder == folders[0])):
            cols = st.columns(3)
            for col, name, mime in zip(cols, ["report.html", "report.md", "findings.json"], ["text/html", "text/markdown", "application/json"]):
                file = safe_report_file(folder, name)
                with col:
                    if file:
                        col.download_button(f"Download {name}", file.read_bytes(), file_name=f"{folder.name}-{name}", mime=mime, key=f"{folder.name}-{name}")
                    else:
                        col.caption(f"{name}: not available")
            audit = safe_report_file(folder, "audit.log")
            if audit:
                st.caption("Audit log is stored on the server and is not exposed as a public download.")

with tab_help:
    st.subheader("Deployment notes")
    st.markdown("""
- **Demo** creates a report from bundled sample data without scanning.
- **Nmap** runs inside the deployment container. Docker needs network raw-socket capabilities.
- **OpenVAS** requires a separately running Greenbone Community Edition/GVM service. Set `GVM_HOST`, `GVM_PORT`, `GVM_USERNAME`, and `GVM_PASSWORD` in the server environment.
- Reports are stored in the persistent `reports/` directory. Back it up and restrict server access.
- Do not expose the Streamlit port directly to the public internet. Put it behind HTTPS and a reverse proxy.
- This dashboard limits targets to private/loopback IP ranges and 256 addresses per scan. Never disable these safeguards for convenience.
""")
