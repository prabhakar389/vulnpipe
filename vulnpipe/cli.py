"""Command-line entry point.

    python -m vulnpipe scan 192.168.56.0/24 --authorized-by "Jane Owner" --business-name "Acme"
    python -m vulnpipe report --nmap-xml raw/nmap.xml --openvas-xml raw/openvas.xml
    python -m vulnpipe demo

Exit codes: 0 ok | 1 findings at/above --fail-on | 2 refused (scope/usage)
            3 scan failed | 130 interrupted
"""

from __future__ import annotations

import argparse
import datetime as dt
import getpass
import json
import logging
import os
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .analyze import build_report, diff_reports
from .knowledge import eol_findings, service_findings
from .models import Finding, Host, Severity
from .nmap_scan import PROFILES, parse_nmap_xml, run_nmap
from .openvas_scan import GvmSettings, parse_openvas_xml, scan_with_openvas
from .report import render_csv, render_diff_markdown, render_html, render_json, render_markdown, render_sarif
from .safety import (
    AuditLog,
    ParseError,
    ScanError,
    ScopeError,
    VulnPipeError,
    clean_operator_name,
    in_scope,
    load_xml_file,
    parse_targets,
    sanitize_text,
    secure_mkdir,
    write_private,
)

log = logging.getLogger("vulnpipe")
SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vulnpipe", description="Scan a network you own and produce a plain-English security report.")
    p.add_argument("--version", action="version", version=f"vulnpipe {__version__}")
    p.add_argument("-v", "--verbose", action="count", default=0)
    sub = p.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--business-name", default="Your business")
    common.add_argument("--out-dir", default="reports", help="where run folders are created (default: ./reports)")
    common.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], help="exit 1 if a finding at/above this severity exists (for CI / scheduled jobs)")
    common.add_argument("--include-info", action="store_true", help="include zero-severity OpenVAS 'log' results")

    s = sub.add_parser("scan", parents=[common], help="run Nmap and/or OpenVAS, then build the report")
    s.add_argument("targets", nargs="+", help="IP addresses or CIDR ranges (no hostnames)")
    s.add_argument("--authorized-by", required=True, help="name of the person who authorised this scan (audit log)")
    s.add_argument("--yes", action="store_true", help="skip the interactive confirmation (required when not run from a terminal)")
    s.add_argument("--allow-public", action="store_true", help="permit non-private addresses (needs written permission)")
    s.add_argument("--max-hosts", type=int, default=256)
    s.add_argument("--profile", choices=sorted(PROFILES), default="standard")
    s.add_argument("--max-rate", type=int, default=300, help="nmap packets/second cap (default 300, gentle)")
    s.add_argument("--no-ping", action="store_true", help="treat all hosts as up (slower; for hosts that block ping)")
    s.add_argument("--os-detect", action="store_true", help="OS fingerprinting (needs root)")
    s.add_argument("--skip-nmap", action="store_true")
    s.add_argument("--skip-openvas", action="store_true")
    s.add_argument("--strict", action="store_true", help="abort if any scanner fails instead of producing a partial report")
    s.add_argument("--nmap-timeout", type=int, default=3600)
    s.add_argument("--openvas-timeout", type=int, default=7200)
    s.add_argument("--gvm-socket", default=os.environ.get("GVM_SOCKET", "/run/gvmd/gvmd.sock"))
    s.add_argument("--gvm-host", default=os.environ.get("GVM_HOST"), help="use TLS to this host instead of the unix socket")
    s.add_argument("--gvm-port", type=int, default=int(os.environ.get("GVM_PORT") or "9390"))

    r = sub.add_parser("report", parents=[common], help="build a report from existing Nmap/OpenVAS XML files")
    r.add_argument("--nmap-xml")
    r.add_argument("--openvas-xml")
    r.add_argument("--scope", nargs="*", default=[], help="drop results outside these ranges")

    sub.add_parser("demo", parents=[common], help="build a report from the bundled sample scan data")

    d = sub.add_parser("diff", help="compare two findings.json files to track new and resolved issues")
    d.add_argument("baseline", help="older findings.json file")
    d.add_argument("current", help="newer findings.json file")
    d.add_argument("--out-dir", help="optional folder to write diff.md and diff.json")
    d.add_argument("--fail-on-new", action="store_true", help="exit 1 if any new findings appeared")

    from .aegisgraph.cli import add_aegis_subcommands

    a = sub.add_parser("aegis", help="AegisGraph attack-path modeling, choke-point optimizer & closed-loop proof")
    add_aegis_subcommands(a)
    return p


# --------------------------------------------------------------------------- helpers


def _run_dir(base: str, prefix: str) -> Path:
    base_dir = secure_mkdir(base)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    for n in range(100):  # two runs in the same second must not collide or overwrite
        path = base_dir / (f"{prefix}-{stamp}" + (f"-{n}" if n else ""))
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            continue
        os.chmod(path, 0o700)
        secure_mkdir(path / "raw")
        return path
    raise VulnPipeError("Could not create a unique run folder.")


def _close_file_handlers() -> None:
    for h in list(log.handlers):
        if isinstance(h, logging.FileHandler):
            log.removeHandler(h)
            h.close()


def _setup_logging(verbose: int, run_dir: Optional[Path]) -> None:
    _close_file_handlers()
    log.handlers.clear()
    log.setLevel(logging.DEBUG)
    console = logging.StreamHandler(sys.stderr)
    console.setLevel(logging.DEBUG if verbose else logging.INFO)
    console.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    log.addHandler(console)
    if run_dir:
        fh = logging.FileHandler(run_dir / "pipeline.log", encoding="utf-8")
        os.chmod(run_dir / "pipeline.log", 0o600)
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        log.addHandler(fh)


def _gather(hosts: List[Host], extra: List[Finding]) -> List[Finding]:
    """Everything derivable from Nmap data: risky services + old software + NSE results."""
    return service_findings(hosts) + eol_findings(hosts) + extra


def _scope_filter(findings: List[Finding], hosts: List[Host], scope: List[str], notes: List[str]):
    if not scope:
        return findings, hosts
    kept_f = [f for f in findings if in_scope(f.host, scope)]
    kept_h = [h for h in hosts if in_scope(h.address, scope)]
    dropped = (len(findings) - len(kept_f)) + (len(hosts) - len(kept_h))
    if dropped:
        log.warning("Dropped %d result(s) outside the authorised scope.", dropped)
        notes.append(f"{dropped} result(s) outside the authorised scope were discarded.")
    return kept_f, kept_h


def _write_outputs(run_dir: Path, rep: dict) -> List[Path]:
    return [
        write_private(run_dir / "report.html", render_html(rep)),
        write_private(run_dir / "report.md", render_markdown(rep)),
        write_private(run_dir / "findings.json", render_json(rep)),
        write_private(run_dir / "findings.csv", render_csv(rep)),
        write_private(run_dir / "findings.sarif", render_sarif(rep)),
    ]


def _finish(args, rep: dict, files: List[Path]) -> int:
    s = rep["summary"]
    print(f"\nGrade: {s['grade']}  -  {s['grade_text']}")
    print("Issues: " + ", ".join(f"{k} {v}" for k, v in s["counts"].items()))
    for f in files:
        print(f"  wrote {f}")
    if rep["meta"]["notes"]:
        print("Warnings:")
        for n in rep["meta"]["notes"]:
            print(f"  - {n}")
    if args.fail_on:
        limit = Severity.from_name(args.fail_on)
        if any(Severity.from_name(i["severity"]) >= limit for i in rep["issues"]):
            return 1
    return 0


# --------------------------------------------------------------------------- commands


def cmd_scan(args) -> int:
    operator = clean_operator_name(args.authorized_by)
    targets = parse_targets(args.targets, allow_public=args.allow_public, max_hosts=args.max_hosts)
    if args.skip_nmap and args.skip_openvas:
        raise ScopeError("Both scanners are skipped; nothing to do.")
    if not args.yes:
        if not sys.stdin.isatty():
            raise ScopeError("Non-interactive run: pass --yes to confirm you are authorised to scan these targets.")
        print(f"About to scan: {', '.join(targets)}")
        if input(f"Confirm that {operator} authorised this scan. Type YES to continue: ").strip() != "YES":
            raise ScopeError("Not confirmed; nothing was scanned.")

    run_dir = _run_dir(args.out_dir, "scan")
    _setup_logging(args.verbose, run_dir)
    audit = AuditLog(run_dir / "audit.log")
    audit.record("scan_requested", operator=operator, targets=targets, profile=args.profile,
                 user=getpass.getuser(), tool_version=__version__)
    log.info("Run folder: %s", run_dir)

    hosts: List[Host] = []
    findings: List[Finding] = []
    hostnames = {}
    notes: List[str] = []
    nmap_ran = openvas_ran = False

    if not args.skip_nmap:
        try:
            log.info("Running Nmap (%s profile)...", args.profile)
            result, _ = run_nmap(targets, run_dir / "raw", profile=args.profile, timeout_s=args.nmap_timeout,
                                 max_rate=args.max_rate, no_ping=args.no_ping, os_detect=args.os_detect, audit=audit)
            hosts = result.hosts
            findings += _gather(hosts, result.findings)
            nmap_ran = True
            log.info("Nmap found %d live host(s).", len(hosts))
        except ScanError as exc:
            if args.strict:
                raise
            msg = f"Nmap did not complete: {sanitize_text(exc, 300)}"
            log.error(msg)
            notes.append(msg)
            audit.record("nmap_failed", error=str(exc))

    if not args.skip_openvas:
        user = os.environ.get("GVM_USERNAME", "")
        password = os.environ.get("GVM_PASSWORD", "")
        if user and not password and sys.stdin.isatty():
            password = getpass.getpass("GVM password: ")
        try:
            log.info("Running OpenVAS scan (this can take a long time)...")
            data = scan_with_openvas(
                targets, GvmSettings(socket_path=args.gvm_socket, host=args.gvm_host, port=args.gvm_port,
                                     username=user, password=password),
                name="vulnpipe", timeout_s=args.openvas_timeout, audit=audit, progress=log.info)
            write_private(run_dir / "raw" / "openvas.xml", data)
            ov = parse_openvas_xml(data, include_info=args.include_info)
            findings += ov.findings
            hostnames.update(ov.hostnames)
            openvas_ran = True
            log.info("OpenVAS reported %d finding(s).", len(ov.findings))
        except ScanError as exc:
            if args.strict:
                raise
            msg = f"OpenVAS did not complete: {sanitize_text(exc, 300)}"
            log.error(msg)
            notes.append(msg)
            audit.record("openvas_failed", error=str(exc))

    if not (nmap_ran or openvas_ran):
        raise ScanError("No scanner produced results, so there is nothing to report.")

    findings, hosts = _scope_filter(findings, hosts, targets, notes)
    rep = build_report(hosts, findings, business=args.business_name, scope=targets, profile=args.profile,
                       authorized_by=operator, notes=notes, nmap_ran=nmap_ran, openvas_ran=openvas_ran,
                       hostnames=hostnames)
    files = _write_outputs(run_dir, rep)
    audit.record("report_written", files=[str(f) for f in files], grade=rep["summary"]["grade"])
    return _finish(args, rep, files)


def _build_from_files(args, nmap_path, openvas_path, scope, prefix) -> int:
    hosts: List[Host] = []
    findings: List[Finding] = []
    hostnames = {}
    notes: List[str] = []
    # Parse (and therefore validate) everything first; only then create the run folder.
    if nmap_path:
        res = parse_nmap_xml(load_xml_file(nmap_path))
        hosts = res.hosts
        findings += _gather(hosts, res.findings)
    if openvas_path:
        ov = parse_openvas_xml(load_xml_file(openvas_path), include_info=args.include_info)
        findings += ov.findings
        hostnames.update(ov.hostnames)
        if ov.skipped_invalid:
            notes.append(f"{ov.skipped_invalid} OpenVAS result(s) had no valid IP address and were ignored.")
    run_dir = _run_dir(args.out_dir, prefix)
    _setup_logging(args.verbose, run_dir)
    try:
        audit = AuditLog(run_dir / "audit.log")
        audit.record(
            "report_from_files",
            nmap=str(nmap_path) if nmap_path else None,
            openvas=str(openvas_path) if openvas_path else None,
            user=getpass.getuser(),
        )
        findings, hosts = _scope_filter(findings, hosts, scope, notes)
        rep = build_report(hosts, findings, business=args.business_name, scope=scope, profile="imported results",
                           notes=notes, nmap_ran=bool(nmap_path), openvas_ran=bool(openvas_path), hostnames=hostnames)
        files = _write_outputs(run_dir, rep)
        return _finish(args, rep, files)
    finally:
        _close_file_handlers()


def cmd_report(args) -> int:
    if not (args.nmap_xml or args.openvas_xml):
        raise ScopeError("Give at least one of --nmap-xml / --openvas-xml.")
    scope = parse_targets(args.scope, allow_public=True, max_hosts=1 << 24) if args.scope else []
    return _build_from_files(args, args.nmap_xml, args.openvas_xml, scope, "report")


def cmd_demo(args) -> int:
    n, o = SAMPLES / "nmap_sample.xml", SAMPLES / "openvas_sample.xml"
    if not (n.is_file() and o.is_file()):
        raise ScanError("Sample files are missing from the samples/ folder.")
    return _build_from_files(args, n, o, ["192.168.56.0/24"], "demo")


def _load_report_json(path: str) -> dict:
    p = Path(path)
    if not p.is_file():
        raise ParseError(f"Report file not found: {p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ParseError(f"Could not read report JSON {p}: {exc}") from exc
    if not isinstance(data, dict) or "issues" not in data:
        raise ParseError(f"{p} does not look like a VulnPipe findings.json report.")
    return data


def cmd_diff(args) -> int:
    baseline = _load_report_json(args.baseline)
    current = _load_report_json(args.current)
    diff = diff_reports(baseline, current)
    md_text = render_diff_markdown(diff)
    print(md_text)
    if args.out_dir:
        out = secure_mkdir(args.out_dir)
        p_md = write_private(out / "diff.md", md_text)
        p_json = write_private(out / "diff.json", json.dumps(diff, indent=2, ensure_ascii=True))
        print(f"  wrote {p_md}\n  wrote {p_json}")
    if args.fail_on_new and diff["summary"]["new"] > 0:
        return 1
    return 0


def cmd_aegis(args) -> int:
    from .aegisgraph.cli import dispatch_aegis

    return dispatch_aegis(args)


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    _setup_logging(args.verbose, None)
    try:
        return {"scan": cmd_scan, "report": cmd_report, "demo": cmd_demo, "diff": cmd_diff, "aegis": cmd_aegis}[args.command](args)
    except ScopeError as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 2
    except VulnPipeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print("\nInterrupted. Any OpenVAS task created by this run has been cleaned up.", file=sys.stderr)
        return 130
    finally:
        _close_file_handlers()
