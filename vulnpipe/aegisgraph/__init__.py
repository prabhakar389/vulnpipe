"""AegisGraph: continuous attack-graph exposure management for VulnPipe.

Extends VulnPipe from flat CVE/service reporting into multi-hop attack-path
modeling, threat-intelligence enrichment (CISA KEV + EPSS), choke-point
remediation optimization, safe validation, remediation-pack generation, and
before/after closed-loop risk verification.

Core runtime uses the Python standard library only (3.9+).
"""

from __future__ import annotations

__version__ = "0.1.0"

from .audit import HashChainedAuditLog, verify_audit_chain
from .chokepoint import benchmark_remediation, find_choke_points
from .graph import AttackGraph, build_attack_graph, export_cypher, export_mermaid
from .importers import from_topology_json, from_trivy_json, from_vulnpipe_report
from .intel import ThreatIntelStore, enrich_graph_intel
from .models import (
    AttackPath,
    ChokePoint,
    EdgeType,
    GraphEdge,
    GraphNode,
    NodeType,
    RemediationAction,
    ValidationResult,
)
from .remediate import diff_aegis_reports, generate_remediation_artifacts
from .validator import validate_paths

__all__ = [
    "__version__",
    "AttackGraph",
    "AttackPath",
    "ChokePoint",
    "EdgeType",
    "GraphEdge",
    "GraphNode",
    "HashChainedAuditLog",
    "NodeType",
    "RemediationAction",
    "ThreatIntelStore",
    "ValidationResult",
    "benchmark_remediation",
    "build_attack_graph",
    "diff_aegis_reports",
    "enrich_graph_intel",
    "export_cypher",
    "export_mermaid",
    "find_choke_points",
    "from_topology_json",
    "from_trivy_json",
    "from_vulnpipe_report",
    "generate_remediation_artifacts",
    "validate_paths",
    "verify_audit_chain",
]
