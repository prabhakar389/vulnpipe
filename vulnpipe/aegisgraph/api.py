"""Minimal hardened REST API server for AegisGraph (Python standard library only)."""

from __future__ import annotations

import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional

from ..safety import ParseError
from . import __version__
from .chokepoint import benchmark_remediation, find_choke_points
from .graph import build_attack_graph, export_mermaid
from .importers import from_topology_json, from_trivy_json, from_vulnpipe_report, load_json_safe
from .intel import ThreatIntelStore, enrich_graph_intel
from .remediate import diff_aegis_reports
from .validator import validate_paths

_MAX_BODY_BYTES = 20 * 1024 * 1024
_ROOT = Path(__file__).resolve().parent.parent.parent
_DEFAULT_VULNPIPE = _ROOT / "reports" / "demo-20261218-044948" / "findings.json"
_SAMPLES = _ROOT / "samples" / "aegisgraph"


def _load_demo_vulnpipe() -> dict:
    """Load the latest demo findings.json if present, else build from bundled XML samples."""
    if _DEFAULT_VULNPIPE.is_file():
        return load_json_safe(_DEFAULT_VULNPIPE)
    reports_dir = _ROOT / "reports"
    if reports_dir.is_dir():
        candidates = sorted(reports_dir.glob("*/findings.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        if candidates:
            return load_json_safe(candidates[0])
    nmap_xml = _ROOT / "samples" / "nmap_sample.xml"
    openvas_xml = _ROOT / "samples" / "openvas_sample.xml"
    if nmap_xml.is_file() and openvas_xml.is_file():
        from ..analyze import build_report
        from ..cli import _gather, _scope_filter
        from ..nmap_scan import parse_nmap_xml
        from ..openvas_scan import parse_openvas_xml
        from ..safety import load_xml_file

        nres = parse_nmap_xml(load_xml_file(nmap_xml))
        ores = parse_openvas_xml(load_xml_file(openvas_xml))
        findings = _gather(nres.hosts, nres.findings) + ores.findings
        notes: list[str] = []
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


def run_analysis_payload(
    vulnpipe_report: dict,
    *,
    trivy_data: Optional[dict] = None,
    topology_data: Optional[dict] = None,
    intel: Optional[ThreatIntelStore] = None,
    validation_mode: str = "simulate",
) -> dict:
    """Pure function executing the full AegisGraph analysis pipeline on in-memory JSON."""
    import datetime as dt

    vp = from_vulnpipe_report(vulnpipe_report)
    tr = from_trivy_json(trivy_data) if trivy_data else None
    tp = from_topology_json(topology_data) if topology_data else None
    graph = build_attack_graph(vp, trivy_norm=tr, topology_norm=tp)
    store = intel or ThreatIntelStore.from_file()
    intel_stats = enrich_graph_intel(graph, store)
    paths = graph.find_attack_paths()
    val_results = validate_paths(graph, paths, mode=validation_mode) if validation_mode != "none" else []
    chokes = find_choke_points(graph, paths)
    bench = benchmark_remediation(graph, paths, chokes)
    mermaid = export_mermaid(graph, paths)
    exposed_jewels = sorted({p.target for p in paths})

    return {
        "schema_version": 1,
        "meta": {
            "name": graph.name,
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "tool_version": __version__,
            "intel_feed": intel_stats["feed_version"],
            "validation_mode": validation_mode,
        },
        "summary": {
            "hosts": sum(1 for n in graph.nodes.values() if n.node_type.value == "host"),
            "containers": sum(1 for n in graph.nodes.values() if n.node_type.value == "container"),
            "iam_roles": sum(1 for n in graph.nodes.values() if n.node_type.value == "iam_role"),
            "crown_jewels": len(graph.crown_jewels()),
            "exposed_crown_jewels": len(exposed_jewels),
            "attack_paths": len(paths),
            "choke_points": len(chokes),
            "kev_findings": intel_stats["kev_findings"],
            "findings_enriched": intel_stats["findings_enriched"],
            "confirmed_paths": sum(1 for p in paths if p.validation_status == "confirmed"),
        },
        "benchmark": bench,
        "choke_points": [c.to_dict() for c in chokes],
        "attack_paths": [p.to_dict() for p in paths],
        "validation_results": [v.to_dict() for v in val_results],
        "graph": graph.to_dict(paths),
        "mermaid": mermaid,
    }


def _make_handler(api_token: str, allow_unauth: bool):
    class AegisHandler(BaseHTTPRequestHandler):
        server_version = f"AegisGraph/{__version__}"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return  # silence noisy default stderr logging

        def _send_json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload, indent=2, ensure_ascii=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            if allow_unauth and not api_token:
                return True
            if not api_token:
                return False
            header = self.headers.get("Authorization", "")
            expected = f"Bearer {api_token}"
            return hmac.compare_digest(header, expected)

        def _read_json(self) -> dict:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise ParseError("Invalid Content-Length header.") from exc
            if length <= 0 or length > _MAX_BODY_BYTES:
                raise ParseError("Request body must be between 1 byte and 20 MB.")
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ParseError(f"Invalid JSON body: {exc}") from exc
            if not isinstance(data, dict):
                raise ParseError("Request JSON must be an object.")
            return data

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "version": __version__})
                return
            if not self._authorized():
                self._send_json(401, {"error": "Unauthorized. Provide Authorization: Bearer <token>."})
                return
            if self.path == "/api/v1/demo":
                try:
                    vp = _load_demo_vulnpipe()
                    tr = load_json_safe(_SAMPLES / "trivy_sample.json") if (_SAMPLES / "trivy_sample.json").is_file() else None
                    tp = load_json_safe(_SAMPLES / "topology.json") if (_SAMPLES / "topology.json").is_file() else None
                    res = run_analysis_payload(vp, trivy_data=tr, topology_data=tp, validation_mode="simulate")
                    self._send_json(200, res)
                except ParseError as exc:
                    self._send_json(404, {"error": str(exc)})
                return
            self._send_json(404, {"error": "Endpoint not found."})

        def do_POST(self) -> None:  # noqa: N802
            if not self._authorized():
                self._send_json(401, {"error": "Unauthorized. Provide Authorization: Bearer <token>."})
                return
            try:
                payload = self._read_json()
                if self.path == "/api/v1/analyze":
                    vp = payload.get("vulnpipe_report")
                    if not isinstance(vp, dict):
                        raise ParseError("Missing 'vulnpipe_report' object.")
                    mode = str(payload.get("validation_mode", "simulate"))
                    if mode not in ("none", "simulate", "tcp_check"):
                        raise ParseError("validation_mode must be 'none', 'simulate', or 'tcp_check'.")
                    res = run_analysis_payload(
                        vp,
                        trivy_data=payload.get("trivy_report"),
                        topology_data=payload.get("topology"),
                        validation_mode=mode,
                    )
                    self._send_json(200, res)
                    return
                if self.path == "/api/v1/diff":
                    base = payload.get("baseline")
                    curr = payload.get("current")
                    if not isinstance(base, dict) or not isinstance(curr, dict):
                        raise ParseError("Provide both 'baseline' and 'current' AegisGraph reports.")
                    self._send_json(200, diff_aegis_reports(base, curr))
                    return
                self._send_json(404, {"error": "Endpoint not found."})
            except ParseError as exc:
                self._send_json(400, {"error": str(exc)})

    return AegisHandler


def serve_api(
    host: str = "127.0.0.1",
    port: int = 8787,
    *,
    api_token: Optional[str] = None,
    allow_unauthenticated_local: bool = False,
) -> None:
    """Start the hardened AegisGraph REST API server."""
    token = api_token if api_token is not None else os.environ.get("AEGISGRAPH_API_TOKEN", "")
    if not token and not allow_unauthenticated_local:
        raise ValueError(
            "Refusing to start unauthenticated API. Set AEGISGRAPH_API_TOKEN or pass --allow-unauthenticated-local."
        )
    if allow_unauthenticated_local and host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("--allow-unauthenticated-local is only allowed on loopback addresses.")
    httpd = ThreadingHTTPServer((host, port), _make_handler(token, allow_unauthenticated_local))
    print(f"AegisGraph API listening on http://{host}:{port} (auth={'bearer' if token else 'disabled-local'})")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down AegisGraph API.")
    finally:
        httpd.server_close()
