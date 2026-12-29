"""Command-line interface for AegisGraph.

    python -m vulnpipe.aegisgraph demo
    python -m vulnpipe.aegisgraph analyze findings.json --trivy-json trivy.json --topology topology.json
    python -m vulnpipe.aegisgraph diff before/aegis_report.json after/aegis_report.json --fail-on-regression
    python -m vulnpipe.aegisgraph verify-audit reports/aegis-*/audit_chain.jsonl
    python -m vulnpipe.aegisgraph serve --port 8787
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path
from typing import List, Optional

from ..cli import _run_dir
from ..safety import ParseError, VulnPipeError, secure_mkdir, write_private
from . import __version__
from .api import run_analysis_payload, serve_api
from .audit import HashChainedAuditLog, verify_audit_chain
from .graph import build_attack_graph, export_cypher
from .importers import from_topology_json, from_trivy_json, from_vulnpipe_report, load_json_safe
from .intel import ThreatIntelStore
from .models import ChokePoint
from .remediate import diff_aegis_reports, generate_remediation_artifacts
from .report import render_aegis_html, render_aegis_json, render_aegis_markdown

ROOT = Path(__file__).resolve().parent.parent.parent
SAMPLES = ROOT / "samples" / "aegisgraph"
DEFAULT_DEMO_VULNPIPE = ROOT / "reports" / "demo-20261218-044948" / "findings.json"


def _load_demo_vulnpipe() -> dict:
    if DEFAULT_DEMO_VULNPIPE.is_file():
        return load_json_safe(DEFAULT_DEMO_VULNPIPE)
    reports_dir = ROOT / "reports"
    if reports_dir.is_dir():
        candidates = sorted(reports_dir.glob("*/findings.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        if candidates:
            return load_json_safe(candidates[0])
    # Stateless fallback: build directly from bundled VulnPipe XML samples in memory
    nmap_xml = ROOT / "samples" / "nmap_sample.xml"
    openvas_xml = ROOT / "samples" / "openvas_sample.xml"
    if nmap_xml.is_file() and openvas_xml.is_file():
        from ..analyze import build_report
        from ..cli import _gather, _scope_filter
        from ..nmap_scan import parse_nmap_xml
        from ..openvas_scan import parse_openvas_xml
        from ..safety import load_xml_file

        nres = parse_nmap_xml(load_xml_file(nmap_xml))
        ores = parse_openvas_xml(load_xml_file(openvas_xml))
        findings = _gather(nres.hosts, nres.findings) + ores.findings
        notes: List[str] = []
        findings, hosts = _scope_filter(findings, nres.hosts, ["192.168.56.0/24"], notes)
        return build_report(
            hosts,
            findings,
            business="Acme Enterprise Lab",
            scope=["192.168.56.0/24"],
            profile="imported results",
            notes=notes,
            nmap_ran=True,
            openvas_ran=True,
            hostnames=ores.hostnames,
        )
    raise ParseError("No VulnPipe findings.json or bundled samples found. Run 'python -m vulnpipe demo' first.")


def _reconstruct_chokepoints(rep: dict) -> List[ChokePoint]:
    return [
        ChokePoint(
            rank=int(c["rank"]),
            remediation_id=c["remediation_id"],
            title=c["title"],
            action_type=c["action_type"],
            target_node_id=c["target_node_id"],
            paths_eliminated=int(c["paths_eliminated"]),
            cumulative_paths_eliminated=int(c["cumulative_paths_eliminated"]),
            cumulative_coverage_pct=float(c["cumulative_coverage_pct"]),
            risk_eliminated=float(c["risk_eliminated"]),
            has_kev=bool(c.get("has_kev", False)),
            max_cvss=float(c.get("max_cvss", 0.0)),
            max_epss=float(c.get("max_epss", 0.0)),
            summary=str(c.get("summary", "")),
        )
        for c in rep.get("choke_points", [])
    ]


def _write_bundle(run_dir: Path, rep: dict, vp: dict, tr: Optional[dict], tp: Optional[dict], *, event: str) -> List[Path]:
    graph = build_attack_graph(
        from_vulnpipe_report(vp),
        trivy_norm=from_trivy_json(tr) if tr else None,
        topology_norm=from_topology_json(tp) if tp else None,
    )
    chokes = _reconstruct_chokepoints(rep)
    artifacts = generate_remediation_artifacts(graph, chokes)

    files = [
        write_private(run_dir / "aegis_report.json", render_aegis_json(rep)),
        write_private(run_dir / "aegis_report.html", render_aegis_html(rep)),
        write_private(run_dir / "aegis_report.md", render_aegis_markdown(rep)),
        write_private(run_dir / "aegis_graph.cypher", export_cypher(graph)),
    ]
    rem_dir = secure_mkdir(run_dir / "remediation")
    for fname, content in artifacts.items():
        files.append(write_private(rem_dir / fname, content))

    audit = HashChainedAuditLog(run_dir / "audit_chain.jsonl")
    audit.record(
        event,
        tool_version=__version__,
        attack_paths=rep["summary"]["attack_paths"],
        exposed_crown_jewels=rep["summary"]["exposed_crown_jewels"],
        choke_points=rep["summary"]["choke_points"],
        kev_findings=rep["summary"]["kev_findings"],
        validation_mode=rep["meta"]["validation_mode"],
    )
    files.append(run_dir / "audit_chain.jsonl")
    return files


def add_aegis_subcommands(parser: argparse.ArgumentParser) -> None:
    sub = parser.add_subparsers(dest="aegis_command", required=True)

    dm = sub.add_parser("demo", help="run full AegisGraph demo (multi-source + intel + choke points + before/after proof)")
    dm.add_argument("--out-dir", default="reports", help="output parent directory (default: ./reports)")

    an = sub.add_parser("analyze", help="build attack graph & choke-point plan from VulnPipe findings.json")
    an.add_argument("findings_json", help="path to VulnPipe findings.json")
    an.add_argument("--trivy-json", help="optional Trivy container scan JSON")
    an.add_argument("--topology", help="optional topology/IAM/crown-jewel JSON")
    an.add_argument("--intel", help="optional custom threat_intel.json snapshot")
    an.add_argument("--live-intel", action="store_true", help="attempt HTTPS refresh from CISA KEV & FIRST EPSS")
    an.add_argument("--validate", choices=["none", "simulate", "tcp_check"], default="simulate")
    an.add_argument("--out-dir", default="reports")

    df = sub.add_parser("diff", help="compare two aegis_report.json files (Before vs After proof)")
    df.add_argument("baseline", help="older aegis_report.json")
    df.add_argument("current", help="newer aegis_report.json")
    df.add_argument("--out-dir", help="optional folder to write aegis_diff.json")
    df.add_argument("--fail-on-regression", action="store_true", help="exit 1 if new crown-jewel paths appear")

    va = sub.add_parser("verify-audit", help="verify tamper-evident SHA-256 hash chain of an audit_chain.jsonl file")
    va.add_argument("audit_log", help="path to audit_chain.jsonl")

    sv = sub.add_parser("serve", help="start hardened local AegisGraph REST API server")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8787)
    sv.add_argument("--allow-unauthenticated-local", action="store_true")


def _print_summary(rep: dict, files: List[Path]) -> None:
    s = rep["summary"]
    b = rep["benchmark"]
    print(f"\nAegisGraph: {rep['meta']['name']}")
    print(f"  Attack paths to crown jewels : {s['attack_paths']} ({s['confirmed_paths']} confirmed)")
    print(f"  Crown jewels exposed         : {s['exposed_crown_jewels']} / {s['crown_jewels']}")
    print(f"  KEV-enriched findings        : {s['kev_findings']} / {s['findings_enriched']}")
    print(f"  Choke points to zero risk    : {b['aegis_steps_to_zero']} (vs {b['naive_cvss_steps_to_zero']} naive CVSS-first, {b['patch_reduction_pct']}% fewer patches)")
    print(f"  Unreachable noise filtered   : {b['isolated_findings']} / {b['total_findings']} ({b['noise_reduction_pct']}%)")
    if rep["choke_points"]:
        print("\nTop Choke Points:")
        for cp in rep["choke_points"][:5]:
            kev = " [KEV]" if cp.get("has_kev") else ""
            print(f"  {cp['rank']}. {cp['title']}{kev} -> breaks {cp['paths_eliminated']} path(s) ({cp['cumulative_coverage_pct']}%)")
    print("\nOutputs:")
    for f in files:
        print(f"  wrote {f}")


def cmd_demo(args) -> int:
    vp = _load_demo_vulnpipe()
    tr = load_json_safe(SAMPLES / "trivy_sample.json") if (SAMPLES / "trivy_sample.json").is_file() else None
    tp_before = load_json_safe(SAMPLES / "topology.json")
    tp_after = load_json_safe(SAMPLES / "topology_after.json") if (SAMPLES / "topology_after.json").is_file() else None
    intel = ThreatIntelStore.from_file(SAMPLES / "threat_intel.json")

    rep_before = run_analysis_payload(vp, trivy_data=tr, topology_data=tp_before, intel=intel, validation_mode="simulate")
    run_dir = _run_dir(args.out_dir, "aegis-demo")
    files = _write_bundle(run_dir, rep_before, vp, tr, tp_before, event="aegis_demo_baseline")

    if tp_after:
        rep_after = run_analysis_payload(vp, trivy_data=tr, topology_data=tp_after, intel=intel, validation_mode="simulate")
        diff = diff_aegis_reports(rep_before, rep_after)
        files.append(write_private(run_dir / "aegis_after_report.json", render_aegis_json(rep_after)))
        files.append(write_private(run_dir / "aegis_diff_proof.json", json.dumps(diff, indent=2, ensure_ascii=True)))
        HashChainedAuditLog(run_dir / "audit_chain.jsonl").record(
            "aegis_demo_proof_diff",
            verdict=diff["verdict"],
            paths_before=diff["paths_before"],
            paths_after=diff["paths_after"],
            exposure_reduction_pct=diff["exposure_reduction_pct"],
        )

    _print_summary(rep_before, files)
    if tp_after:
        print(
            f"\nClosed-Loop Proof Diff: {diff['paths_before']} paths -> {diff['paths_after']} paths "
            f"({diff['exposure_reduction_pct']}% risk reduction, verdict: {diff['verdict']})"
        )
    return 0


def cmd_analyze(args) -> int:
    vp = load_json_safe(args.findings_json)
    tr = load_json_safe(args.trivy_json) if args.trivy_json else None
    tp = load_json_safe(args.topology) if args.topology else None
    intel = ThreatIntelStore.from_file(args.intel) if args.intel else ThreatIntelStore.from_file()
    if args.live_intel:
        all_cves = {c for i in vp.get("issues", []) for c in i.get("cves", [])}
        try:
            intel.refresh_live(all_cves)
        except OSError as exc:
            print(f"Warning: live intel refresh failed ({exc}); falling back to local snapshot.", file=sys.stderr)
    rep = run_analysis_payload(vp, trivy_data=tr, topology_data=tp, intel=intel, validation_mode=args.validate)
    run_dir = _run_dir(args.out_dir, "aegis")
    files = _write_bundle(run_dir, rep, vp, tr, tp, event="aegis_analyze")
    _print_summary(rep, files)
    return 0


def cmd_diff(args) -> int:
    base = load_json_safe(args.baseline)
    curr = load_json_safe(args.current)
    diff = diff_aegis_reports(base, curr)
    print(json.dumps(diff, indent=2, ensure_ascii=True))
    if args.out_dir:
        out = secure_mkdir(args.out_dir)
        write_private(out / "aegis_diff.json", json.dumps(diff, indent=2, ensure_ascii=True))
    if args.fail_on_regression and diff["verdict"] in ("regressed", "mixed"):
        return 1
    return 0


def cmd_verify_audit(args) -> int:
    ok, count, err = verify_audit_chain(args.audit_log)
    if ok:
        print(f"VALID: {count} hash-chained audit entries verified in {args.audit_log}")
        return 0
    print(f"INVALID: {err}", file=sys.stderr)
    return 1


def cmd_serve(args) -> int:
    try:
        serve_api(
            host=args.host,
            port=args.port,
            api_token=os.environ.get("AEGISGRAPH_API_TOKEN", ""),
            allow_unauthenticated_local=args.allow_unauthenticated_local,
        )
    except ValueError as exc:
        print(f"Refused: {exc}", file=sys.stderr)
        return 2
    return 0


def dispatch_aegis(args) -> int:
    handlers = {
        "demo": cmd_demo,
        "analyze": cmd_analyze,
        "diff": cmd_diff,
        "verify-audit": cmd_verify_audit,
        "serve": cmd_serve,
    }
    return handlers[args.aegis_command](args)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="aegisgraph",
        description="AegisGraph: attack-path exposure management & closed-loop remediation engine for VulnPipe.",
    )
    parser.add_argument("--version", action="version", version=f"aegisgraph {__version__}")
    add_aegis_subcommands(parser)
    args = parser.parse_args(argv)
    try:
        return dispatch_aegis(args)
    except VulnPipeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
