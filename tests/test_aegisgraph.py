"""Tests for AegisGraph (compatible with both unittest and pytest)."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from vulnpipe.aegisgraph.api import _make_handler, run_analysis_payload
from vulnpipe.aegisgraph.audit import HashChainedAuditLog, verify_audit_chain
from vulnpipe.aegisgraph.chokepoint import benchmark_remediation, find_choke_points
from vulnpipe.aegisgraph.cli import main as aegis_main
from vulnpipe.aegisgraph.graph import AttackGraph, build_attack_graph, export_cypher, export_mermaid
from vulnpipe.aegisgraph.importers import from_topology_json, from_trivy_json, from_vulnpipe_report, load_json_safe
from vulnpipe.aegisgraph.intel import ThreatIntelStore, compute_composite_risk, enrich_graph_intel
from vulnpipe.aegisgraph.models import EdgeType, GraphEdge, GraphNode, NodeType, RemediationAction
from vulnpipe.aegisgraph.remediate import diff_aegis_reports, generate_remediation_artifacts
from vulnpipe.aegisgraph.report import render_aegis_html, render_aegis_markdown
from vulnpipe.aegisgraph.validator import validate_paths

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples" / "aegisgraph"
DEMO_FINDINGS = ROOT / "reports" / "demo-20261218-044948" / "findings.json"


class TestAegisGraphCore(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.vp = load_json_safe(DEMO_FINDINGS)
        cls.tr = load_json_safe(SAMPLES / "trivy_sample.json")
        cls.tp = load_json_safe(SAMPLES / "topology.json")
        cls.tp_after = load_json_safe(SAMPLES / "topology_after.json")
        cls.intel = ThreatIntelStore.from_file(SAMPLES / "threat_intel.json")

    def test_composite_risk_prefers_reachable_kev_over_isolated_critical(self) -> None:
        isolated_crit = compute_composite_risk(cvss=9.8, epss=0.02, kev=False, reachable=False, criticality=1.0)
        reachable_kev = compute_composite_risk(cvss=7.5, epss=0.85, kev=True, reachable=True, criticality=1.0)
        self.assertGreater(reachable_kev, isolated_crit)

    def test_full_demo_payload_and_chokepoint_efficiency(self) -> None:
        rep = run_analysis_payload(
            self.vp,
            trivy_data=self.tr,
            topology_data=self.tp,
            intel=self.intel,
            validation_mode="simulate",
        )
        s = rep["summary"]
        b = rep["benchmark"]
        self.assertGreaterEqual(s["attack_paths"], 3)
        self.assertEqual(s["crown_jewels"], 2)
        self.assertEqual(s["exposed_crown_jewels"], 2)
        self.assertGreaterEqual(s["kev_findings"], 2)
        self.assertGreater(s["confirmed_paths"], 0)
        self.assertGreater(b["aegis_steps_to_zero"], 0)
        self.assertLessEqual(b["aegis_steps_to_zero"], b["naive_cvss_steps_to_zero"])
        self.assertGreater(b["isolated_findings"], 0)
        self.assertEqual(rep["choke_points"][-1]["cumulative_coverage_pct"], 100.0)

    def test_before_after_diff_proves_risk_reduction(self) -> None:
        before = run_analysis_payload(self.vp, trivy_data=self.tr, topology_data=self.tp, intel=self.intel, validation_mode="simulate")
        after = run_analysis_payload(self.vp, trivy_data=self.tr, topology_data=self.tp_after, intel=self.intel, validation_mode="simulate")
        diff = diff_aegis_reports(before, after)
        self.assertEqual(diff["verdict"], "improved")
        self.assertEqual(diff["paths_after"], 0)
        self.assertEqual(diff["exposure_reduction_pct"], 100.0)
        self.assertEqual(len(diff["crown_jewels_secured"]), 2)

    def test_cycle_safety_in_path_enumeration(self) -> None:
        g = AttackGraph("cycle-test")
        g.add_node(GraphNode("internet", NodeType.INTERNET, "Internet"))
        g.add_node(GraphNode("host:a", NodeType.HOST, "A"))
        g.add_node(GraphNode("host:b", NodeType.HOST, "B"))
        g.add_node(GraphNode("jewel:db", NodeType.CROWN_JEWEL, "DB"))
        g.add_edge(GraphEdge("e1", "internet", "host:a", EdgeType.REACHES))
        g.add_edge(GraphEdge("e2", "host:a", "host:b", EdgeType.LATERAL_MOVE))
        g.add_edge(GraphEdge("e3", "host:b", "host:a", EdgeType.LATERAL_MOVE))
        g.add_edge(GraphEdge("e4", "host:b", "jewel:db", EdgeType.ACCESSES_DATA))
        paths = g.find_attack_paths(max_hops=6, max_paths=50)
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0].nodes, ["internet", "host:a", "host:b", "jewel:db"])

    def test_tcp_check_refuses_public_target(self) -> None:
        g = AttackGraph("scope-test")
        g.add_node(GraphNode("internet", NodeType.INTERNET, "Internet"))
        g.add_node(GraphNode("svc:8.8.8.8:53", NodeType.SERVICE, "dns", {"address": "8.8.8.8", "port": 53}))
        g.add_node(GraphNode("jewel:x", NodeType.CROWN_JEWEL, "X"))
        g.add_edge(GraphEdge("e1", "internet", "svc:8.8.8.8:53", EdgeType.REACHES))
        g.add_edge(GraphEdge("e2", "svc:8.8.8.8:53", "jewel:x", EdgeType.ACCESSES_DATA))
        paths = g.find_attack_paths()
        res = validate_paths(g, paths, mode="tcp_check")
        self.assertEqual(res[0].status, "theoretical")
        self.assertEqual(res[0].probes[0]["result"], "skipped_scope")

    def test_html_csp_and_xss_escaping(self) -> None:
        poisoned_vp = json.loads(json.dumps(self.vp))
        poisoned_vp["meta"]["business"] = '<script>alert("xss")</script>'
        poisoned_vp["issues"][0]["title"] = '<img src=x onerror=alert(1)>'
        rep = run_analysis_payload(poisoned_vp, trivy_data=self.tr, topology_data=self.tp, intel=self.intel, validation_mode="simulate")
        html_out = render_aegis_html(rep)
        self.assertIn("default-src 'none'", html_out)
        self.assertNotIn("<script>alert", html_out)
        self.assertNotIn("<img src=x onerror", html_out)
        self.assertIn("<svg viewBox=", html_out)
        md_out = render_aegis_markdown(rep)
        self.assertIn("```mermaid", md_out)

    def test_cypher_and_remediation_artifacts_escaping(self) -> None:
        g = build_attack_graph(
            from_vulnpipe_report(self.vp),
            trivy_norm=from_trivy_json(self.tr),
            topology_norm=from_topology_json(self.tp),
        )
        enrich_graph_intel(g, self.intel)
        g.add_node(GraphNode("host:evil", NodeType.HOST, "bad'host\\name\nnext"))
        cypher = export_cypher(g)
        self.assertIn("MERGE (n:AegisNode:", cypher)
        self.assertIn("bad\\'host\\\\name next", cypher)
        paths = g.find_attack_paths()
        chokes = find_choke_points(g, paths)
        arts = generate_remediation_artifacts(g, chokes)
        self.assertIn("remediation_plan.md", arts)
        self.assertIn("ansible_hardening.yml", arts)
        self.assertIn("firewall_rules.sh", arts)
        self.assertIn("terraform_sg_patch.tf", arts)
        self.assertIn("DRY-RUN:", arts["firewall_rules.sh"])
        mermaid = export_mermaid(g, paths)
        self.assertTrue(mermaid.startswith("flowchart LR"))

    def test_hash_chained_audit_log_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "audit_chain.jsonl"
            audit = HashChainedAuditLog(log_path)
            audit.record("first", user="alice", api_key="SHOULD_NOT_APPEAR")
            audit.record("second", count=3)
            audit.record("third", verdict="improved")

            raw = log_path.read_text(encoding="utf-8")
            self.assertNotIn("SHOULD_NOT_APPEAR", raw)
            ok, count, err = verify_audit_chain(log_path)
            self.assertTrue(ok, err)
            self.assertEqual(count, 3)

            # Tamper with line 2
            lines = log_path.read_text(encoding="utf-8").splitlines()
            tampered = json.loads(lines[1])
            tampered["count"] = 999
            lines[1] = json.dumps(tampered)
            log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ok2, _, err2 = verify_audit_chain(log_path)
            self.assertFalse(ok2)
            self.assertIn("hash mismatch", err2 or "")

    def test_api_auth_and_endpoints(self) -> None:
        token = "unit-test-secret-token"
        server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(token, False))
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # 1. /health works without token
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as r:
                self.assertEqual(r.status, 200)
            # 2. /api/v1/demo fails closed without token
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/demo", timeout=5)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()
            # 3. /api/v1/demo succeeds with valid Bearer token
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v1/demo",
                headers={"Authorization": f"Bearer {token}"},
            )
            with urllib.request.urlopen(req, timeout=5) as r2:
                body = json.loads(r2.read().decode("utf-8"))
                self.assertGreater(body["summary"]["attack_paths"], 0)
            # 4. /api/v1/analyze accepts POST payload
            payload = json.dumps({"vulnpipe_report": self.vp, "topology": self.tp}).encode("utf-8")
            req3 = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v1/analyze",
                data=payload,
                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req3, timeout=5) as r3:
                body3 = json.loads(r3.read().decode("utf-8"))
                self.assertIn("choke_points", body3)
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_demo_and_verify_audit_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc = aegis_main(["demo", "--out-dir", tmp])
            self.assertEqual(rc, 0)
            run_dirs = [p for p in Path(tmp).iterdir() if p.is_dir()]
            self.assertEqual(len(run_dirs), 1)
            rd = run_dirs[0]
            for expected in (
                "aegis_report.json",
                "aegis_report.html",
                "aegis_report.md",
                "aegis_graph.cypher",
                "aegis_after_report.json",
                "aegis_diff_proof.json",
                "audit_chain.jsonl",
            ):
                self.assertTrue((rd / expected).is_file(), f"Missing {expected}")
            rc_verify = aegis_main(["verify-audit", str(rd / "audit_chain.jsonl")])
            self.assertEqual(rc_verify, 0)


if __name__ == "__main__":
    unittest.main()
