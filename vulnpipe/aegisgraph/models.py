"""Unified asset, vulnerability, identity, and attack-path data models."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class NodeType(str, Enum):
    INTERNET = "internet"
    HOST = "host"
    SERVICE = "service"
    CONTAINER = "container"
    IAM_ROLE = "iam_role"
    CROWN_JEWEL = "crown_jewel"
    FINDING = "finding"


class EdgeType(str, Enum):
    REACHES = "REACHES"
    EXPOSES = "EXPOSES"
    RUNS_CONTAINER = "RUNS_CONTAINER"
    HAS_FINDING = "HAS_FINDING"
    CAN_ASSUME = "CAN_ASSUME"
    LATERAL_MOVE = "LATERAL_MOVE"
    ACCESSES_DATA = "ACCESSES_DATA"
    EXPLOITS_TO = "EXPLOITS_TO"


@dataclass
class GraphNode:
    id: str
    node_type: NodeType
    label: str
    properties: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "type": self.node_type.value,
            "label": self.label,
            "properties": dict(self.properties),
        }


@dataclass
class GraphEdge:
    id: str
    source: str
    target: str
    edge_type: EdgeType
    weight: float = 1.0  # traversal likelihood (0.01 - 1.0)
    remediation_id: Optional[str] = None
    properties: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "source": self.source,
            "target": self.target,
            "type": self.edge_type.value,
            "weight": round(float(self.weight), 4),
            "remediation_id": self.remediation_id,
            "properties": dict(self.properties),
        }


@dataclass
class RemediationAction:
    id: str
    title: str
    action_type: str  # "patch", "firewall", "disable_service", "iam_policy", "auth_hardening", "container_upgrade"
    target_node_id: str
    summary: str
    command_hint: str = ""
    severity: str = "High"
    cvss: float = 0.0
    epss: float = 0.0
    kev: bool = False
    cves: List[str] = field(default_factory=list)
    effort: str = "Low"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "action_type": self.action_type,
            "target_node_id": self.target_node_id,
            "summary": self.summary,
            "command_hint": self.command_hint,
            "severity": self.severity,
            "cvss": round(float(self.cvss), 1),
            "epss": round(float(self.epss), 4),
            "kev": bool(self.kev),
            "cves": list(self.cves),
            "effort": self.effort,
            "metadata": dict(self.metadata),
        }


@dataclass
class AttackPath:
    id: str
    source: str
    target: str  # crown jewel node id
    nodes: List[str]
    edge_ids: List[str]
    remediation_ids: List[str]
    risk_score: float  # 0 - 100
    likelihood: float  # 0.0 - 1.0
    has_kev: bool = False
    max_cvss: float = 0.0
    max_epss: float = 0.0
    validation_status: str = "theoretical"  # theoretical | confirmed | partial | blocked
    validation_evidence: str = ""

    @property
    def signature(self) -> str:
        return " -> ".join(self.nodes)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "source": self.source,
            "target": self.target,
            "nodes": list(self.nodes),
            "edge_ids": list(self.edge_ids),
            "remediation_ids": list(self.remediation_ids),
            "signature": self.signature,
            "hops": max(0, len(self.nodes) - 1),
            "risk_score": round(float(self.risk_score), 2),
            "likelihood": round(float(self.likelihood), 4),
            "has_kev": bool(self.has_kev),
            "max_cvss": round(float(self.max_cvss), 1),
            "max_epss": round(float(self.max_epss), 4),
            "validation_status": self.validation_status,
            "validation_evidence": self.validation_evidence,
        }


@dataclass
class ChokePoint:
    rank: int
    remediation_id: str
    title: str
    action_type: str
    target_node_id: str
    paths_eliminated: int
    cumulative_paths_eliminated: int
    cumulative_coverage_pct: float
    risk_eliminated: float
    has_kev: bool
    max_cvss: float
    max_epss: float
    summary: str

    def to_dict(self) -> dict:
        return {
            "rank": self.rank,
            "remediation_id": self.remediation_id,
            "title": self.title,
            "action_type": self.action_type,
            "target_node_id": self.target_node_id,
            "paths_eliminated": self.paths_eliminated,
            "cumulative_paths_eliminated": self.cumulative_paths_eliminated,
            "cumulative_coverage_pct": round(float(self.cumulative_coverage_pct), 1),
            "risk_eliminated": round(float(self.risk_eliminated), 2),
            "has_kev": bool(self.has_kev),
            "max_cvss": round(float(self.max_cvss), 1),
            "max_epss": round(float(self.max_epss), 4),
            "summary": self.summary,
        }


@dataclass
class ValidationResult:
    path_id: str
    mode: str  # "simulate" | "tcp_check"
    status: str  # "confirmed" | "partial" | "blocked" | "theoretical"
    checked_at: str
    evidence: str
    probes: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "path_id": self.path_id,
            "mode": self.mode,
            "status": self.status,
            "checked_at": self.checked_at,
            "evidence": self.evidence,
            "probes": list(self.probes),
        }
