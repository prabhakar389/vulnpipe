"""Closed-loop remediation artifact generator and Before/After attack-graph diff proof."""

from __future__ import annotations

import datetime as dt
import re
from typing import Dict, List, Sequence, Set

from .graph import AttackGraph
from .models import ChokePoint


def _safe_yaml_str(val: str) -> str:
    clean = re.sub(r"[\r\n]+", " ", str(val)).replace('"', '\\"')
    return f'"{clean}"'


def _safe_shell_comment(val: str) -> str:
    return re.sub(r"[\r\n]+", " ", str(val))


def generate_remediation_artifacts(
    graph: AttackGraph,
    choke_points: Sequence[ChokePoint],
) -> Dict[str, str]:
    """Generate review-ready remediation packs (Markdown runbook, Ansible, Firewall, Terraform)."""
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

    # 1. Markdown runbook
    md_lines = [
        f"# AegisGraph Remediation Plan — {graph.name}",
        "",
        f"Generated: `{now}`",
        "",
        "> **Review required:** Apply these changes in staging/check mode first and verify with a follow-up VulnPipe scan.",
        "",
        "| Rank | Action ID | Type | Paths Broken | Cumulative % | KEV | Action |",
        "|---:|---|---|---:|---:|---|---|",
    ]
    for cp in choke_points:
        md_lines.append(
            f"| {cp.rank} | `{cp.remediation_id}` | `{cp.action_type}` | {cp.paths_eliminated} "
            f"| {cp.cumulative_coverage_pct:.1f}% | {'YES' if cp.has_kev else 'no'} | {cp.title} |"
        )
    md_lines.append("")
    for cp in choke_points:
        md_lines.extend([
            f"## {cp.rank}. {cp.title}",
            f"- **ID:** `{cp.remediation_id}`",
            f"- **Type:** `{cp.action_type}`  |  **Target:** `{cp.target_node_id}`",
            f"- **Impact:** Eliminates **{cp.paths_eliminated}** attack path(s) ({cp.cumulative_coverage_pct:.1f}% cumulative coverage).",
            f"- **Action:** {cp.summary}",
            "- [ ] Approved by system owner",
            "- [ ] Applied & re-scanned with VulnPipe",
            "",
        ])

    # 2. Check-mode-safe Ansible playbook
    ansible_lines = [
        "---",
        f"# AegisGraph Auto-Generated Hardening Playbook ({now})",
        "# Run dry-run first: ansible-playbook --check --diff ansible_hardening.yml",
        "- name: AegisGraph choke-point remediation",
        "  hosts: all",
        "  become: true",
        "  gather_facts: true",
        "  tasks:",
    ]
    fw_lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        f"# AegisGraph Dry-Run Firewall Script ({now})",
        "# Every rule is printed first; review and uncomment only verified rules.",
        "",
    ]
    tf_lines = [
        f"# AegisGraph Least-Privilege Security Group Suggestions ({now})",
        "# Review and adapt to your cloud provider / VPC resource names before applying.",
        "",
    ]

    for cp in choke_points:
        rem = graph.remediations.get(cp.remediation_id)
        meta = rem.metadata if rem else {}
        host = str(meta.get("host", "target_host"))
        port = meta.get("port")
        safe_name = _safe_yaml_str(f"[{cp.rank}] {cp.title}")

        if cp.action_type == "firewall" and port:
            ansible_lines.extend([
                f"    - name: {safe_name}",
                "      ansible.builtin.debug:",
                f"        msg: {_safe_yaml_str(f'Restrict TCP/{port} on {host}: {cp.summary}')}",
                "      # Uncomment ufw rule after verifying admin jump-host access:",
                "      # community.general.ufw:",
                "      #   rule: deny",
                f"      #   port: '{port}'",
                "      #   proto: tcp",
                f"      when: inventory_hostname == {_safe_yaml_str(host)}",
            ])
            fw_lines.extend([
                f"# [{cp.rank}] {_safe_shell_comment(cp.title)}",
                f"echo 'DRY-RUN: restrict TCP/{port} on {host}'",
                f"# ufw deny in to {host} port {port} proto tcp",
                "",
            ])
            tf_lines.extend([
                f"# [{cp.rank}] {cp.title}",
                f"# Remove ingress tcp/{port} from untrusted CIDR on resource targeting {host}",
                f"# resource \"aws_vpc_security_group_ingress_rule\" \"allow_vpn_{port}\" {{",
                "#   security_group_id = var.target_sg_id",
                "#   cidr_ipv4         = var.corporate_vpn_cidr",
                f"#   from_port         = {port}",
                f"#   to_port           = {port}",
                '#   ip_protocol       = "tcp"',
                "# }",
                "",
            ])
        elif cp.action_type == "firewall":
            src_seg = str(meta.get("from", "source_host")).removeprefix("host:")
            dst_seg = str(meta.get("to", cp.target_node_id)).removeprefix("host:")
            ansible_lines.extend([
                f"    - name: {safe_name}",
                "      ansible.builtin.debug:",
                f"        msg: {_safe_yaml_str(f'Segment lateral traffic {src_seg} -> {dst_seg}: {cp.summary}')}",
            ])
            fw_lines.extend([
                f"# [{cp.rank}] {_safe_shell_comment(cp.title)}",
                f"echo 'DRY-RUN: segment lateral traffic from {src_seg} to {dst_seg}'",
                f"# ufw deny in from {src_seg} to {dst_seg}",
                "",
            ])
            tf_lines.extend([
                f"# [{cp.rank}] {cp.title}",
                f"# Enforce east-west segmentation rule restricting {src_seg} -> {dst_seg}",
                "",
            ])
        elif cp.action_type == "container_upgrade":
            img = meta.get("image", "image")
            pkg = meta.get("package", "pkg")
            fix_v = meta.get("fixed_version", "latest")
            ansible_lines.extend([
                f"    - name: {safe_name}",
                "      ansible.builtin.debug:",
                f"        msg: {_safe_yaml_str(f'Rebuild {img} upgrading {pkg} to {fix_v}')}",
            ])
        elif cp.action_type == "iam_policy":
            ansible_lines.extend([
                f"    - name: {safe_name}",
                "      ansible.builtin.debug:",
                f"        msg: {_safe_yaml_str(f'Apply least-privilege IAM trust policy: {cp.summary}')}",
            ])
            tf_lines.extend([
                f"# [{cp.rank}] {cp.title}",
                f"# Narrow AssumeRole trust policy principal for role '{meta.get('role', 'role')}'",
                f"# Remove excessive trust from: {meta.get('principal', 'principal')}",
                "",
            ])
        else:
            ansible_lines.extend([
                f"    - name: {safe_name}",
                "      ansible.builtin.debug:",
                f"        msg: {_safe_yaml_str(cp.summary)}",
            ])

    return {
        "remediation_plan.md": "\n".join(md_lines) + "\n",
        "ansible_hardening.yml": "\n".join(ansible_lines) + "\n",
        "firewall_rules.sh": "\n".join(fw_lines),
        "terraform_sg_patch.tf": "\n".join(tf_lines),
    }


def diff_aegis_reports(baseline: dict, current: dict) -> dict:
    """Compare two AegisGraph report dicts to prove closed-loop risk reduction."""
    base_paths = {p["signature"]: p for p in baseline.get("attack_paths", [])}
    curr_paths = {p["signature"]: p for p in current.get("attack_paths", [])}

    eliminated = [base_paths[s] for s in sorted(set(base_paths) - set(curr_paths))]
    introduced = [curr_paths[s] for s in sorted(set(curr_paths) - set(base_paths))]
    persisting = [curr_paths[s] for s in sorted(set(base_paths) & set(curr_paths))]

    base_risk = sum(float(p.get("risk_score", 0.0)) for p in base_paths.values())
    curr_risk = sum(float(p.get("risk_score", 0.0)) for p in curr_paths.values())
    reduction_pct = (
        round(((base_risk - curr_risk) / base_risk) * 100.0, 1)
        if base_risk > 0
        else (0.0 if curr_risk == 0 else -100.0)
    )

    base_exposed_jewels: Set[str] = {p["target"] for p in base_paths.values()}
    curr_exposed_jewels: Set[str] = {p["target"] for p in curr_paths.values()}
    secured_jewels = sorted(base_exposed_jewels - curr_exposed_jewels)

    if len(curr_paths) < len(base_paths) and not introduced:
        verdict = "improved"
    elif len(curr_paths) > len(base_paths) or introduced:
        verdict = "regressed" if len(curr_paths) >= len(base_paths) else "mixed"
    else:
        verdict = "unchanged"

    return {
        "schema_version": 1,
        "verdict": verdict,
        "baseline_name": baseline.get("meta", {}).get("name", ""),
        "current_name": current.get("meta", {}).get("name", ""),
        "paths_before": len(base_paths),
        "paths_after": len(curr_paths),
        "paths_eliminated": len(eliminated),
        "paths_introduced": len(introduced),
        "paths_persisting": len(persisting),
        "risk_before": round(base_risk, 2),
        "risk_after": round(curr_risk, 2),
        "exposure_reduction_pct": reduction_pct,
        "crown_jewels_secured": secured_jewels,
        "crown_jewels_still_exposed": sorted(curr_exposed_jewels),
        "eliminated_paths": eliminated,
        "introduced_paths": introduced,
    }
