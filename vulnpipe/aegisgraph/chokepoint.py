"""Choke-point remediation optimizer and CVSS-first vs AegisGraph-first benchmark."""

from __future__ import annotations

from typing import Dict, List, Sequence, Set

from .graph import AttackGraph
from .models import AttackPath, ChokePoint


def find_choke_points(
    graph: AttackGraph,
    paths: Sequence[AttackPath],
    *,
    max_steps: int = 15,
) -> List[ChokePoint]:
    """Greedy weighted hitting-set solver selecting minimal fixes that break maximum attack paths."""
    if not paths:
        return []

    total_paths = len(paths)
    uncovered: Set[str] = {p.id for p in paths}
    path_map: Dict[str, AttackPath] = {p.id: p for p in paths}
    rem_to_paths: Dict[str, Set[str]] = {}
    for p in paths:
        for rid in p.remediation_ids:
            rem_to_paths.setdefault(rid, set()).add(p.id)

    selected: List[ChokePoint] = []
    used: Set[str] = set()
    cum_eliminated = 0

    for rank in range(1, max_steps + 1):
        if not uncovered:
            break
        best_rid = None
        best_score = -1.0
        best_hits: Set[str] = set()
        for rid, pset in rem_to_paths.items():
            if rid in used:
                continue
            hits = pset & uncovered
            if not hits:
                continue
            risk_sum = sum(path_map[pid].risk_score for pid in hits)
            rem = graph.remediations.get(rid)
            kev_bonus = 25.0 if (rem and rem.kev) else 0.0
            effort_bonus = 5.0 if (rem and rem.effort == "Low") else 0.0
            # Primary objective: break the most paths & total risk with fewest fixes
            score = len(hits) * 1000.0 + risk_sum + kev_bonus + effort_bonus
            if score > best_score:
                best_score = score
                best_rid = rid
                best_hits = hits
        if not best_rid:
            break
        used.add(best_rid)
        uncovered -= best_hits
        cum_eliminated += len(best_hits)
        rem = graph.remediations.get(best_rid)
        selected.append(
            ChokePoint(
                rank=rank,
                remediation_id=best_rid,
                title=rem.title if rem else best_rid,
                action_type=rem.action_type if rem else "patch",
                target_node_id=rem.target_node_id if rem else "",
                paths_eliminated=len(best_hits),
                cumulative_paths_eliminated=cum_eliminated,
                cumulative_coverage_pct=round((cum_eliminated / total_paths) * 100.0, 1),
                risk_eliminated=round(sum(path_map[pid].risk_score for pid in best_hits), 2),
                has_kev=bool(rem.kev) if rem else False,
                max_cvss=round(rem.cvss, 1) if rem else 0.0,
                max_epss=round(rem.epss, 4) if rem else 0.0,
                summary=rem.summary if rem else "",
            )
        )
    return selected


def benchmark_remediation(
    graph: AttackGraph,
    paths: Sequence[AttackPath],
    choke_points: Sequence[ChokePoint],
) -> dict:
    """Compare Naive CVSS-First patching vs. AegisGraph Choke-Point ordering.

    Returns curve points and efficiency delta showing how many fewer fixes are
    required to achieve zero attack-path exposure.
    """
    total_paths = len(paths)
    total_risk = sum(p.risk_score for p in paths) or 1.0

    def simulate(ordered_rids: Sequence[str]) -> List[dict]:
        remaining = {p.id: p for p in paths}
        curve = [{
            "step": 0,
            "remediation_id": "",
            "paths_remaining": len(remaining),
            "risk_remaining_pct": 100.0 if total_paths else 0.0,
        }]
        for step, rid in enumerate(ordered_rids, 1):
            remaining = {pid: p for pid, p in remaining.items() if rid not in p.remediation_ids}
            rem_risk = sum(p.risk_score for p in remaining.values())
            curve.append({
                "step": step,
                "remediation_id": rid,
                "paths_remaining": len(remaining),
                "risk_remaining_pct": round((rem_risk / total_risk) * 100.0, 1) if total_paths else 0.0,
            })
            if not remaining:
                break
        return curve

    # Naive order: sort ALL known remediations strictly by raw CVSS descending
    naive_rids = [
        r.id
        for r in sorted(
            graph.remediations.values(),
            key=lambda r: (-r.cvss, r.title.lower()),
        )
    ]
    aegis_rids = [cp.remediation_id for cp in choke_points]

    naive_curve = simulate(naive_rids)
    aegis_curve = simulate(aegis_rids)

    def steps_to_zero(curve: List[dict]) -> int:
        for pt in curve:
            if pt["paths_remaining"] == 0:
                return int(pt["step"])
        return int(curve[-1]["step"]) if curve else 0

    naive_zero = steps_to_zero(naive_curve)
    aegis_zero = steps_to_zero(aegis_curve)
    savings_pct = round(((naive_zero - aegis_zero) / naive_zero) * 100.0, 1) if naive_zero > 0 else 0.0

    # Isolated/unreachable noise reduction
    reachable = graph.reachable_from_entry()
    all_findings = [n for n in graph.nodes.values() if n.node_type.value == "finding"]
    isolated = sum(
        1
        for n in all_findings
        if not n.properties.get("reachable", n.id in reachable or n.properties.get("host_node_id") in reachable)
    )
    noise_drop_pct = round((isolated / len(all_findings)) * 100.0, 1) if all_findings else 0.0

    return {
        "total_paths": total_paths,
        "aegis_steps_to_zero": aegis_zero,
        "naive_cvss_steps_to_zero": naive_zero,
        "patch_reduction_pct": max(0.0, savings_pct),
        "total_findings": len(all_findings),
        "isolated_findings": isolated,
        "noise_reduction_pct": noise_drop_pct,
        "aegis_curve": aegis_curve,
        "naive_cvss_curve": naive_curve,
    }
