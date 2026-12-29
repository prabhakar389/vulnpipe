"""Safe Purple-Team attack-path hypothesis validator.

Two non-destructive modes:
- simulate (default): deterministic evidence verification against bundled/recorded lab state.
- tcp_check: private/loopback-only TCP connect probe (enforced by VulnPipe's parse_targets guard).
  Never sends exploit payloads.
"""

from __future__ import annotations

import datetime as dt
import socket
from typing import Dict, List, Sequence

from ..safety import ScopeError, parse_targets
from .graph import AttackGraph
from .models import AttackPath, ValidationResult


def _probe_tcp(host: str, port: int, timeout_s: float = 1.5) -> bool:
    """Strictly non-destructive TCP handshake check on an already scope-validated private IP."""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout_s):
            return True
    except OSError:
        return False


def validate_paths(
    graph: AttackGraph,
    paths: Sequence[AttackPath],
    *,
    mode: str = "simulate",
    timeout_s: float = 1.5,
) -> List[ValidationResult]:
    """Validate attack-path hypotheses and annotate each AttackPath in place."""
    if mode not in ("simulate", "tcp_check"):
        raise ValueError(f"Unsupported validation mode: {mode!r}")

    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    closed_ports = {
        str(x).lower() for x in graph.lab_state.get("closed_ports", [])
    }
    patched_rems = set(graph.lab_state.get("patched_remediations", []))
    edge_map = {e.id: e for e in graph.edges}
    results: List[ValidationResult] = []

    for path in paths:
        probes: List[dict] = []
        blocked_reasons: List[str] = []
        confirmed_hops = 0
        total_checked = 0

        if mode == "simulate":
            for eid in path.edge_ids:
                edge = edge_map.get(eid)
                if not edge:
                    continue
                if edge.remediation_id and edge.remediation_id in patched_rems:
                    blocked_reasons.append(f"Remediation {edge.remediation_id} already applied")
                    probes.append({"edge": eid, "result": "blocked"})
                    total_checked += 1
                    continue
                dst_node = graph.nodes.get(edge.target)
                if dst_node and dst_node.node_type.value == "service":
                    key = f"{dst_node.properties.get('address')}:{dst_node.properties.get('port')}".lower()
                    total_checked += 1
                    if key in closed_ports:
                        blocked_reasons.append(f"Service {key} closed in lab state")
                        probes.append({"edge": eid, "service": key, "result": "closed"})
                    else:
                        confirmed_hops += 1
                        probes.append({"edge": eid, "service": key, "result": "reachable"})
                elif edge.remediation_id:
                    total_checked += 1
                    confirmed_hops += 1
                    probes.append({"edge": eid, "result": "verified_policy_or_vuln"})

            if blocked_reasons:
                status = "blocked"
                evidence = "; ".join(blocked_reasons)
            elif total_checked > 0 and confirmed_hops == total_checked:
                status = "confirmed"
                evidence = f"All {confirmed_hops} controllable hop(s) confirmed active against lab evidence."
            elif confirmed_hops > 0:
                status = "partial"
                evidence = f"{confirmed_hops}/{total_checked} hop(s) confirmed; remaining hops theoretical."
            else:
                status = "theoretical"
                evidence = "No direct probe metadata recorded."

        else:  # tcp_check — strictly private/loopback only via VulnPipe scope guard
            open_count = 0
            for nid in path.nodes:
                node = graph.nodes.get(nid)
                if not node or node.node_type.value != "service":
                    continue
                addr = str(node.properties.get("address", ""))
                port = node.properties.get("port")
                if not addr or port is None:
                    continue
                try:
                    parse_targets([addr], allow_public=False, max_hosts=1)
                except ScopeError as exc:
                    blocked_reasons.append(f"Skipped non-private target {addr}: {exc}")
                    probes.append({"target": f"{addr}:{port}", "result": "skipped_scope"})
                    continue
                total_checked += 1
                is_open = _probe_tcp(addr, int(port), timeout_s=timeout_s)
                probes.append({"target": f"{addr}:{port}", "result": "open" if is_open else "closed"})
                if is_open:
                    open_count += 1
                else:
                    blocked_reasons.append(f"{addr}:{port} refused/closed")

            if total_checked == 0:
                status = "theoretical"
                evidence = "No in-scope private TCP service hops to probe."
            elif open_count == total_checked:
                status = "confirmed"
                evidence = f"All {open_count} private TCP service hop(s) responded."
            elif open_count == 0:
                status = "blocked"
                evidence = "; ".join(blocked_reasons) or "All probed service ports were closed."
            else:
                status = "partial"
                evidence = f"{open_count}/{total_checked} TCP hop(s) responded; {'; '.join(blocked_reasons)}"

        path.validation_status = status
        path.validation_evidence = evidence
        results.append(
            ValidationResult(
                path_id=path.id,
                mode=mode,
                status=status,
                checked_at=now,
                evidence=evidence,
                probes=probes,
            )
        )

    return results
