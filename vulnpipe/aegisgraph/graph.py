"""Pure-stdlib multi-hop attack graph engine with Neo4j Cypher and Mermaid exporters."""

from __future__ import annotations

import ipaddress
import re
from collections import deque
from typing import Dict, List, Optional, Set, Tuple

from ..models import clamp_score, slugify
from .models import AttackPath, EdgeType, GraphEdge, GraphNode, NodeType, RemediationAction


def _cypher_str(val) -> str:
    """Safely quote a string literal for Neo4j Cypher."""
    text = str(val if val is not None else "")
    text = text.replace("\\", "\\\\").replace("'", "\\'").replace("\n", " ").replace("\r", " ")
    return f"'{text}'"


def _safe_cypher_id(val: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", str(val))


def _mermaid_label(val: str) -> str:
    return str(val).replace('"', "'").replace("\n", " ").replace("<", "&lt;").replace(">", "&gt;")


class AttackGraph:
    """Directed exposure graph modeling network, container, IAM, and crown-jewel paths."""

    def __init__(self, name: str = "AegisGraph Assessment"):
        self.name = name
        self.nodes: Dict[str, GraphNode] = {}
        self.edges: List[GraphEdge] = []
        self._edge_ids: Set[str] = set()
        self._outgoing: Dict[str, List[GraphEdge]] = {}
        self.remediations: Dict[str, RemediationAction] = {}
        self.entry_nodes: List[str] = ["internet"]
        self.lab_state: Dict[str, dict] = {}

    def add_node(self, node: GraphNode) -> GraphNode:
        existing = self.nodes.get(node.id)
        if existing:
            existing.properties.update(node.properties)
            return existing
        self.nodes[node.id] = node
        self._outgoing.setdefault(node.id, [])
        return node

    def add_edge(self, edge: GraphEdge) -> Optional[GraphEdge]:
        if edge.source not in self.nodes or edge.target not in self.nodes:
            return None
        if edge.id in self._edge_ids:
            return None
        self._edge_ids.add(edge.id)
        self.edges.append(edge)
        self._outgoing.setdefault(edge.source, []).append(edge)
        return edge

    def add_remediation(self, rem: RemediationAction) -> RemediationAction:
        existing = self.remediations.get(rem.id)
        if existing:
            existing.cves = sorted(set(existing.cves) | set(rem.cves))
            existing.cvss = max(existing.cvss, rem.cvss)
            existing.epss = max(existing.epss, rem.epss)
            existing.kev = existing.kev or rem.kev
            return existing
        self.remediations[rem.id] = rem
        return rem

    def crown_jewels(self) -> List[str]:
        return [nid for nid, n in self.nodes.items() if n.node_type == NodeType.CROWN_JEWEL]

    def reachable_from_entry(self) -> Set[str]:
        """BFS over all attack-traversal edges starting from entry nodes."""
        visited: Set[str] = set()
        q: deque[str] = deque()
        for entry in self.entry_nodes:
            if entry in self.nodes and entry not in visited:
                visited.add(entry)
                q.append(entry)
        while q:
            cur = q.popleft()
            for edge in self._outgoing.get(cur, []):
                if edge.target not in visited:
                    visited.add(edge.target)
                    q.append(edge.target)
        return visited

    def find_attack_paths(self, *, max_hops: int = 8, max_paths: int = 200) -> List[AttackPath]:
        """Enumerate bounded simple attack paths from entry nodes to crown jewels."""
        jewels = set(self.crown_jewels())
        if not jewels:
            return []

        raw_paths: List[Tuple[List[str], List[GraphEdge]]] = []
        edge_map: Dict[str, GraphEdge] = {e.id: e for e in self.edges}

        def dfs(cur: str, visited: Set[str], node_seq: List[str], edge_seq: List[GraphEdge]) -> None:
            if len(raw_paths) >= max_paths:
                return
            if cur in jewels and len(edge_seq) > 0:
                raw_paths.append((list(node_seq), list(edge_seq)))
                return
            if len(edge_seq) >= max_hops:
                return
            for edge in self._outgoing.get(cur, []):
                nxt = edge.target
                if nxt in visited:
                    continue
                visited.add(nxt)
                node_seq.append(nxt)
                edge_seq.append(edge)
                dfs(nxt, visited, node_seq, edge_seq)
                edge_seq.pop()
                node_seq.pop()
                visited.remove(nxt)

        for entry in self.entry_nodes:
            if entry in self.nodes:
                dfs(entry, {entry}, [entry], [])

        paths: List[AttackPath] = []
        for idx, (n_seq, e_seq) in enumerate(raw_paths, 1):
            # Attenuated path likelihood across hops
            likelihood = 1.0
            rem_ids: List[str] = []
            max_cvss = 0.0
            max_epss = 0.0
            has_kev = False
            for e in e_seq:
                likelihood *= min(0.99, max(0.15, e.weight))
                if e.remediation_id and e.remediation_id not in rem_ids:
                    rem_ids.append(e.remediation_id)
                    rem = self.remediations.get(e.remediation_id)
                    if rem:
                        max_cvss = max(max_cvss, rem.cvss)
                        max_epss = max(max_epss, rem.epss)
                        has_kev = has_kev or rem.kev
            target_node = self.nodes.get(n_seq[-1])
            crit = float(target_node.properties.get("criticality", 1.0)) if target_node else 1.0
            # Risk score (0-100): likelihood + crown-jewel criticality + KEV/CVSS urgency
            kev_boost = 18.0 if has_kev else 0.0
            cvss_factor = (max_cvss / 10.0) * 22.0
            risk_score = min(100.0, max(5.0, (likelihood * 60.0 + cvss_factor + kev_boost) * min(1.2, crit)))

            paths.append(
                AttackPath(
                    id=f"P-{idx:03d}",
                    source=n_seq[0],
                    target=n_seq[-1],
                    nodes=n_seq,
                    edge_ids=[e.id for e in e_seq if e.id in edge_map],
                    remediation_ids=rem_ids,
                    risk_score=round(risk_score, 2),
                    likelihood=round(likelihood, 4),
                    has_kev=has_kev,
                    max_cvss=round(max_cvss, 1),
                    max_epss=round(max_epss, 4),
                )
            )

        paths.sort(key=lambda p: (-int(p.has_kev), -p.risk_score, len(p.nodes), p.signature))
        for new_idx, path in enumerate(paths, 1):
            path.id = f"P-{new_idx:03d}"
        return paths

    def to_dict(self, paths: Optional[List[AttackPath]] = None) -> dict:
        reachable = self.reachable_from_entry()
        finding_nodes = [n for n in self.nodes.values() if n.node_type == NodeType.FINDING]
        reachable_findings = sum(
            1 for n in finding_nodes if n.properties.get("reachable", n.id in reachable or n.properties.get("host_node_id") in reachable)
        )
        return {
            "name": self.name,
            "entry_nodes": list(self.entry_nodes),
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges],
            "remediations": [r.to_dict() for r in self.remediations.values()],
            "stats": {
                "total_nodes": len(self.nodes),
                "total_edges": len(self.edges),
                "hosts": sum(1 for n in self.nodes.values() if n.node_type == NodeType.HOST),
                "containers": sum(1 for n in self.nodes.values() if n.node_type == NodeType.CONTAINER),
                "iam_roles": sum(1 for n in self.nodes.values() if n.node_type == NodeType.IAM_ROLE),
                "crown_jewels": len(self.crown_jewels()),
                "findings": len(finding_nodes),
                "reachable_findings": reachable_findings,
                "isolated_findings": len(finding_nodes) - reachable_findings,
                "attack_paths": len(paths) if paths is not None else 0,
            },
        }


def _host_node_id(address: str) -> str:
    return f"host:{address}"


def _edge_id(src: str, edge_type: EdgeType, dst: str, suffix: str = "") -> str:
    tail = f":{suffix}" if suffix else ""
    return f"{src}|{edge_type.value}|{dst}{tail}"


def _is_high_risk_finding(cvss: float, title: str, cves: List[str]) -> bool:
    t = title.lower()
    return cvss >= 7.0 or bool(cves) or any(
        k in t for k in ("password", "unprotected", "telnet", "back door", "ms17-010", "smb", "rdp", "mysql", "redis")
    )


def build_attack_graph(
    vulnpipe_norm: dict,
    *,
    trivy_norm: Optional[dict] = None,
    topology_norm: Optional[dict] = None,
) -> AttackGraph:
    """Fuse VulnPipe findings, optional Trivy container scans, and topology/IAM rules."""
    topo = topology_norm or {
        "name": vulnpipe_norm.get("business", "VulnPipe Assessment"),
        "entry_nodes": ["internet"],
        "host_exposure": [],
        "lateral_links": [],
        "containers": [],
        "iam_roles": [],
        "crown_jewels": [],
        "host_criticality": {},
        "lab_state": {},
    }

    graph = AttackGraph(name=topo.get("name") or vulnpipe_norm.get("business", "AegisGraph"))
    graph.entry_nodes = list(topo.get("entry_nodes") or ["internet"])
    graph.lab_state = dict(topo.get("lab_state") or {})
    host_crit = topo.get("host_criticality") or {}

    # 1. Entry nodes
    for entry in graph.entry_nodes:
        graph.add_node(GraphNode(id=entry, node_type=NodeType.INTERNET, label=entry.replace("_", " ").title()))

    # 2. Hosts and services from VulnPipe
    hosts = vulnpipe_norm.get("hosts", {})
    for addr, h in hosts.items():
        hid = _host_node_id(addr)
        hostname = h.get("hostname") or ""
        label = f"{hostname} ({addr})" if hostname else addr
        crit = float(host_crit.get(addr, 1.0))
        graph.add_node(GraphNode(
            id=hid,
            node_type=NodeType.HOST,
            label=label,
            properties={
                "address": addr,
                "hostname": hostname,
                "os_guess": h.get("os_guess", ""),
                "criticality": crit,
            },
        ))
        for svc in h.get("services", []):
            port = svc.get("port")
            if port is None:
                continue
            sid = f"svc:{addr}:{port}"
            svc_label = f"{svc.get('name') or 'tcp'}/{port}"
            graph.add_node(GraphNode(
                id=sid,
                node_type=NodeType.SERVICE,
                label=svc_label,
                properties={
                    "address": addr,
                    "port": port,
                    "proto": svc.get("proto", "tcp"),
                    "product": svc.get("product", ""),
                    "version": svc.get("version", ""),
                },
            ))
            graph.add_edge(GraphEdge(
                id=_edge_id(hid, EdgeType.EXPOSES, sid),
                source=hid,
                target=sid,
                edge_type=EdgeType.EXPOSES,
                weight=0.92,
            ))

    # 3. VulnPipe findings attached to hosts (and pivot-enabling edges when exploitable)
    findings_by_host: Dict[str, List[dict]] = {}
    for f in vulnpipe_norm.get("findings", []):
        addr = f["host"]
        hid = _host_node_id(addr)
        if hid not in graph.nodes:
            graph.add_node(GraphNode(id=hid, node_type=NodeType.HOST, label=addr, properties={"address": addr, "criticality": float(host_crit.get(addr, 1.0))}))
        port = f.get("port")
        port_tag = f":{port}" if port is not None else ""
        fid = f"finding:{addr}{port_tag}:{f['key']}"
        rem_id = f"rem:{addr}{port_tag}:{f['key']}"
        cvss = clamp_score(f.get("cvss", 0.0))
        cves = list(f.get("cves", []))

        graph.add_node(GraphNode(
            id=fid,
            node_type=NodeType.FINDING,
            label=f["title"],
            properties={
                "source": "vulnpipe",
                "host": addr,
                "host_node_id": hid,
                "port": port,
                "severity": f["severity"],
                "cvss": cvss,
                "cves": cves,
                "confidence": f.get("confidence", 90),
                "criticality": float(host_crit.get(addr, 1.0)),
                "exploitable": _is_high_risk_finding(cvss, f["title"], cves),
            },
        ))
        graph.add_remediation(RemediationAction(
            id=rem_id,
            title=f"{f['title']} on {addr}{port_tag}",
            action_type=f.get("action_type", "patch"),
            target_node_id=hid,
            summary=f.get("fix") or f"Remediate {f['title']} on {addr}{port_tag}.",
            severity=f["severity"],
            cvss=cvss,
            cves=cves,
            effort="Low" if f.get("action_type") in ("firewall", "auth_hardening", "disable_service") else "Medium",
            metadata={"host": addr, "port": port, "proto": f.get("proto", "tcp"), "source": "vulnpipe"},
        ))
        anchor = f"svc:{addr}:{port}" if (port is not None and f"svc:{addr}:{port}" in graph.nodes) else hid
        graph.add_edge(GraphEdge(
            id=_edge_id(anchor, EdgeType.HAS_FINDING, fid),
            source=anchor,
            target=fid,
            edge_type=EdgeType.HAS_FINDING,
            weight=max(0.25, cvss / 10.0),
            remediation_id=rem_id,
        ))
        findings_by_host.setdefault(addr, []).append({**f, "finding_id": fid, "rem_id": rem_id})

    # 4. Containers (from topology bindings + Trivy scan results)
    trivy_containers = (trivy_norm or {}).get("containers", {})
    trivy_findings = (trivy_norm or {}).get("findings", [])

    for c_def in topo.get("containers", []):
        cid = str(c_def.get("id", "")).strip()
        if not cid:
            continue
        node_id = cid if cid.startswith("container:") else f"container:{cid}"
        host_addr = str(c_def.get("host", "")).strip()
        image = str(c_def.get("image", cid))
        graph.add_node(GraphNode(
            id=node_id,
            node_type=NodeType.CONTAINER,
            label=f"{c_def.get('name') or cid} ({image})",
            properties={"image": image, "host": host_addr, "exposed_port": c_def.get("port")},
        ))
        if host_addr and _host_node_id(host_addr) in graph.nodes:
            src_node = _host_node_id(host_addr)
            if c_def.get("port") and f"svc:{host_addr}:{c_def['port']}" in graph.nodes:
                src_node = f"svc:{host_addr}:{c_def['port']}"
            graph.add_edge(GraphEdge(
                id=_edge_id(src_node, EdgeType.RUNS_CONTAINER, node_id),
                source=src_node,
                target=node_id,
                edge_type=EdgeType.RUNS_CONTAINER,
                weight=0.88,
            ))
        # Match Trivy findings by image name or container id
        for tf in trivy_findings:
            if tf.get("image") == image or tf.get("container_id") == slugify(image) or tf.get("container_id") == cid:
                tf_id = f"finding:{cid}:{tf['key']}"
                rem_id = f"rem:{cid}:{tf['key']}"
                cvss = clamp_score(tf.get("cvss", 0.0))
                graph.add_node(GraphNode(
                    id=tf_id,
                    node_type=NodeType.FINDING,
                    label=tf["title"],
                    properties={
                        "source": "trivy",
                        "host": host_addr,
                        "host_node_id": node_id,
                        "severity": tf["severity"],
                        "cvss": cvss,
                        "cves": tf.get("cves", []),
                        "package": tf.get("package", ""),
                        "fixed_version": tf.get("fixed_version", ""),
                        "criticality": float(host_crit.get(host_addr, 1.0)),
                        "exploitable": cvss >= 7.0,
                    },
                ))
                graph.add_remediation(RemediationAction(
                    id=rem_id,
                    title=f"Upgrade {tf.get('package', 'package')} in {image} ({', '.join(tf.get('cves', [])) or tf['key']})",
                    action_type="container_upgrade",
                    target_node_id=node_id,
                    summary=tf["fix"],
                    severity=tf["severity"],
                    cvss=cvss,
                    cves=tf.get("cves", []),
                    effort="Low",
                    metadata={
                        "image": image,
                        "package": tf.get("package", ""),
                        "fixed_version": tf.get("fixed_version", ""),
                        "source": "trivy",
                    },
                ))
                graph.add_edge(GraphEdge(
                    id=_edge_id(node_id, EdgeType.HAS_FINDING, tf_id),
                    source=node_id,
                    target=tf_id,
                    edge_type=EdgeType.HAS_FINDING,
                    weight=max(0.25, cvss / 10.0),
                    remediation_id=rem_id,
                ))

    # Also register standalone Trivy containers not mapped to a host (shown as isolated assets)
    for key, c_info in trivy_containers.items():
        node_id = f"container:{key}"
        if not any(n.properties.get("image") == c_info.get("image") for n in graph.nodes.values() if n.node_type == NodeType.CONTAINER):
            graph.add_node(GraphNode(id=node_id, node_type=NodeType.CONTAINER, label=c_info.get("image", key), properties=c_info))

    # 5. Internet / entry-zone exposure rules
    # Only auto-infer exposure when NO topology config was supplied at all.
    # An explicit empty list (`"host_exposure": []`) means external routes were closed!
    if topology_norm is not None:
        for exp in topo.get("host_exposure", []):
            src = str(exp.get("from", "internet"))
            dst_host = str(exp.get("host", "")).strip()
            port = exp.get("port")
            if src not in graph.nodes or not dst_host:
                continue
            target = f"svc:{dst_host}:{port}" if (port is not None and f"svc:{dst_host}:{port}" in graph.nodes) else _host_node_id(dst_host)
            if target not in graph.nodes:
                continue
            rem_id = None
            if exp.get("remediable", True):
                rem_id = f"rem:fw:{src}:{dst_host}:{port or 'any'}"
                graph.add_remediation(RemediationAction(
                    id=rem_id,
                    title=f"Restrict external exposure to {dst_host}{f':{port}' if port else ''} from {src}",
                    action_type="firewall",
                    target_node_id=target,
                    summary=str(exp.get("remediation") or f"Block direct {src} access to {dst_host}{f' port {port}' if port else ''}; enforce VPN or bastion."),
                    severity="High",
                    cvss=8.2,
                    effort="Low",
                    metadata={"host": dst_host, "port": port, "from": src, "source": "topology"},
                ))
            graph.add_edge(GraphEdge(
                id=_edge_id(src, EdgeType.REACHES, target, str(port or "any")),
                source=src,
                target=target,
                edge_type=EdgeType.REACHES,
                weight=float(exp.get("weight", 0.90)),
                remediation_id=rem_id,
                properties={"reason": str(exp.get("reason", "Exposed network route")), "port": port},
            ))
    else:
        # Sensible automatic fallback when no topology file is supplied: expose hosts with high/critical services
        for addr, flist in findings_by_host.items():
            if any(f["cvss"] >= 7.0 for f in flist):
                graph.add_edge(GraphEdge(
                    id=_edge_id("internet", EdgeType.REACHES, _host_node_id(addr)),
                    source="internet",
                    target=_host_node_id(addr),
                    edge_type=EdgeType.REACHES,
                    weight=0.75,
                    properties={"reason": "Auto-inferred exposure (no topology supplied)"},
                ))

    # 6. Lateral movement edges (optionally gated by an exploitable finding/remediation)
    for link in topo.get("lateral_links", []):
        src = str(link.get("source", "")).strip()
        dst = str(link.get("target", "")).strip()
        if not src or not dst:
            continue
        src_id = src if ":" in src or src in graph.nodes else _host_node_id(src)
        dst_id = dst if ":" in dst or dst in graph.nodes else _host_node_id(dst)
        if src_id not in graph.nodes or dst_id not in graph.nodes:
            continue
        rem_id = None
        via_key = str(link.get("via_finding_key", "")).strip()
        via_addr = str(link.get("via_host", src)).strip()
        if via_key:
            for f in findings_by_host.get(via_addr, []):
                if via_key in f["key"] or via_key.lower() in f["title"].lower() or any(via_key.upper() == c for c in f.get("cves", [])):
                    rem_id = f["rem_id"]
                    break
        if rem_id is None and link.get("remediation"):
            rem_id = f"rem:lat:{slugify(src_id)}:{slugify(dst_host := dst_id)}"
            graph.add_remediation(RemediationAction(
                id=rem_id,
                title=str(link.get("remediation_title") or f"Segment lateral path {src_id} -> {dst_host}"),
                action_type="firewall",
                target_node_id=dst_id,
                summary=str(link["remediation"]),
                severity="High",
                cvss=7.8,
                effort="Low",
                metadata={"source": "topology", "from": src_id, "to": dst_id},
            ))
        graph.add_edge(GraphEdge(
            id=_edge_id(src_id, EdgeType.LATERAL_MOVE, dst_id, slugify(str(link.get("reason", "pivot")))[:24]),
            source=src_id,
            target=dst_id,
            edge_type=EdgeType.LATERAL_MOVE,
            weight=float(link.get("weight", 0.78)),
            remediation_id=rem_id,
            properties={"reason": str(link.get("reason", "Internal lateral movement"))},
        ))

    # 7. IAM roles & trust edges
    for role in topo.get("iam_roles", []):
        rid = str(role.get("id", "")).strip()
        if not rid:
            continue
        role_node_id = rid if rid.startswith("iam:") else f"iam:{rid}"
        graph.add_node(GraphNode(
            id=role_node_id,
            node_type=NodeType.IAM_ROLE,
            label=str(role.get("name", rid)),
            properties={"privileges": list(role.get("privileges", []))},
        ))
        for assumable_from in role.get("assumable_by", []):
            src_raw = str(assumable_from).strip()
            src_id = src_raw if (":" in src_raw or src_raw in graph.nodes) else _host_node_id(src_raw)
            if src_id not in graph.nodes:
                continue
            rem_id = None
            if role.get("overprivileged", True):
                rem_id = f"rem:iam:{slugify(role_node_id)}:{slugify(src_id)}"
                graph.add_remediation(RemediationAction(
                    id=rem_id,
                    title=f"Restrict IAM role '{role.get('name', rid)}' trust from {src_id}",
                    action_type="iam_policy",
                    target_node_id=role_node_id,
                    summary=str(role.get("remediation") or f"Apply least-privilege trust policy on {role.get('name', rid)} and remove implicit access from {src_id}."),
                    severity="High",
                    cvss=8.0,
                    effort="Low",
                    metadata={"role": rid, "principal": src_id, "source": "iam"},
                ))
            graph.add_edge(GraphEdge(
                id=_edge_id(src_id, EdgeType.CAN_ASSUME, role_node_id),
                source=src_id,
                target=role_node_id,
                edge_type=EdgeType.CAN_ASSUME,
                weight=float(role.get("weight", 0.85)),
                remediation_id=rem_id,
                properties={"reason": str(role.get("reason", "Over-permissive trust policy"))},
            ))

    # 8. Crown jewels
    for cj in topo.get("crown_jewels", []):
        cid = str(cj.get("id", "")).strip()
        if not cid:
            continue
        cj_node_id = cid if cid.startswith("jewel:") else f"jewel:{cid}"
        graph.add_node(GraphNode(
            id=cj_node_id,
            node_type=NodeType.CROWN_JEWEL,
            label=str(cj.get("name", cid)),
            properties={
                "classification": str(cj.get("classification", "Confidential")),
                "criticality": float(cj.get("criticality", 1.2)),
                "owner": str(cj.get("owner", "Security")),
            },
        ))
        for accessor in cj.get("accessed_from", []):
            src_raw = str(accessor.get("node") if isinstance(accessor, dict) else accessor).strip()
            src_id = src_raw if (":" in src_raw or src_raw in graph.nodes) else _host_node_id(src_raw)
            if src_id not in graph.nodes:
                continue
            rem_id = None
            via_key = accessor.get("via_finding_key", "") if isinstance(accessor, dict) else ""
            if via_key:
                host_key = src_id.removeprefix("host:")
                for f in findings_by_host.get(host_key, []):
                    if via_key in f["key"] or via_key.lower() in f["title"].lower() or any(via_key.upper() == c for c in f.get("cves", [])):
                        rem_id = f["rem_id"]
                        break
            reason = accessor.get("reason", "Direct data access") if isinstance(accessor, dict) else "Direct data access"
            weight = float(accessor.get("weight", 0.90)) if isinstance(accessor, dict) else 0.90
            graph.add_edge(GraphEdge(
                id=_edge_id(src_id, EdgeType.ACCESSES_DATA, cj_node_id, slugify(str(reason))[:24]),
                source=src_id,
                target=cj_node_id,
                edge_type=EdgeType.ACCESSES_DATA,
                weight=weight,
                remediation_id=rem_id,
                properties={"reason": str(reason)},
            ))

    # If no crown jewels were defined, promote any host running a database/backup service
    if not graph.crown_jewels():
        for addr, h in hosts.items():
            for svc in h.get("services", []):
                if svc.get("port") in (3306, 5432, 1433, 27017, 6379):
                    cj_id = f"jewel:{addr}:{svc['port']}"
                    graph.add_node(GraphNode(
                        id=cj_id,
                        node_type=NodeType.CROWN_JEWEL,
                        label=f"Data Store ({svc.get('name') or svc['port']} on {addr})",
                        properties={"criticality": 1.15, "auto_inferred": True},
                    ))
                    src = f"svc:{addr}:{svc['port']}" if f"svc:{addr}:{svc['port']}" in graph.nodes else _host_node_id(addr)
                    graph.add_edge(GraphEdge(
                        id=_edge_id(src, EdgeType.ACCESSES_DATA, cj_id),
                        source=src,
                        target=cj_id,
                        edge_type=EdgeType.ACCESSES_DATA,
                        weight=0.92,
                    ))

    # Validate any host nodes look reasonable for properties (non-fatal)
    for n in graph.nodes.values():
        if n.node_type == NodeType.HOST and n.properties.get("address"):
            try:
                ip = ipaddress.ip_address(n.properties["address"])
                n.properties["is_private"] = ip.is_private or ip.is_loopback
            except ValueError:
                n.properties["is_private"] = False

    return graph


def export_cypher(graph: AttackGraph) -> str:
    """Generate a Neo4j Cypher import script representing the attack graph."""
    lines = [
        "// AegisGraph Neo4j Cypher Import",
        "// Load in Neo4j Browser or via: cypher-shell < aegis_graph.cypher",
        "CREATE CONSTRAINT aegis_node_id IF NOT EXISTS FOR (n:AegisNode) REQUIRE n.id IS UNIQUE;",
        "",
    ]
    label_map = {
        NodeType.INTERNET: "Internet",
        NodeType.HOST: "Host",
        NodeType.SERVICE: "Service",
        NodeType.CONTAINER: "Container",
        NodeType.IAM_ROLE: "IamRole",
        NodeType.CROWN_JEWEL: "CrownJewel",
        NodeType.FINDING: "Finding",
    }
    for n in graph.nodes.values():
        neo_label = label_map.get(n.node_type, "Asset")
        props = {
            "id": n.id,
            "label": n.label,
            "node_type": n.node_type.value,
        }
        for k, v in n.properties.items():
            if isinstance(v, (str, int, float, bool)):
                props[k] = v
        prop_str = ", ".join(
            f"{_safe_cypher_id(k)}: {_cypher_str(v) if isinstance(v, str) else ('true' if v is True else 'false' if v is False else v)}"
            for k, v in props.items()
        )
        lines.append(f"MERGE (n:AegisNode:{neo_label} {{{prop_str}}});")

    lines.append("")
    for e in graph.edges:
        rel = _safe_cypher_id(e.edge_type.value)
        rem_part = f", remediation_id: {_cypher_str(e.remediation_id)}" if e.remediation_id else ""
        lines.append(
            f"MATCH (a:AegisNode {{id: {_cypher_str(e.source)}}}), (b:AegisNode {{id: {_cypher_str(e.target)}}}) "
            f"MERGE (a)-[r:{rel} {{id: {_cypher_str(e.id)}}}]->(b) "
            f"SET r.weight = {e.weight}{rem_part};"
        )
    return "\n".join(lines) + "\n"


def export_mermaid(graph: AttackGraph, paths: Optional[List[AttackPath]] = None, max_edges: int = 45) -> str:
    """Generate a compact Mermaid flowchart highlighting attack paths to crown jewels."""
    active_nodes: Set[str] = set()
    active_edge_ids: Set[str] = set()
    if paths:
        for p in paths:
            active_nodes.update(p.nodes)
            active_edge_ids.update(p.edge_ids)

    lines = ["flowchart LR"]
    shown_nodes: Set[str] = set()

    def declare_node(nid: str) -> None:
        if nid in shown_nodes or nid not in graph.nodes:
            return
        shown_nodes.add(nid)
        n = graph.nodes[nid]
        sid = _safe_cypher_id(nid)
        lbl = _mermaid_label(n.label[:42])
        if n.node_type == NodeType.CROWN_JEWEL:
            lines.append(f'    {sid}[["{lbl}"]]:::jewel')
        elif n.node_type == NodeType.INTERNET:
            lines.append(f'    {sid}(("{lbl}")):::entry')
        elif n.node_type == NodeType.IAM_ROLE:
            lines.append(f'    {sid}{{{{"{lbl}"}}}}:::iam')
        elif n.node_type == NodeType.CONTAINER:
            lines.append(f'    {sid}[("{lbl}")]:::container')
        else:
            lines.append(f'    {sid}["{lbl}"]')

    chosen_edges = [e for e in graph.edges if not active_edge_ids or e.id in active_edge_ids][:max_edges]
    if not chosen_edges:
        chosen_edges = graph.edges[:max_edges]

    for e in chosen_edges:
        declare_node(e.source)
        declare_node(e.target)
        s_id = _safe_cypher_id(e.source)
        t_id = _safe_cypher_id(e.target)
        lines.append(f"    {s_id} -->|{e.edge_type.value}| {t_id}")

    lines.extend([
        "    classDef entry fill:#1e293b,color:#fff,stroke:#0f172a;",
        "    classDef jewel fill:#b00020,color:#fff,stroke:#7f0000,stroke-width:2px;",
        "    classDef iam fill:#b26a00,color:#fff,stroke:#7c4a00;",
        "    classDef container fill:#1565c0,color:#fff,stroke:#0d47a1;",
    ])
    return "\n".join(lines)
