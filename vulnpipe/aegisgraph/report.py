"""Hardened zero-JS HTML, Markdown, and JSON report renderers for AegisGraph."""

from __future__ import annotations

import json
from typing import List

from ..report import esc, md


def _benchmark_svg(benchmark: dict) -> str:
    """Pure SVG chart (zero JS, strict CSP compatible) comparing AegisGraph vs Naive CVSS."""
    aegis = benchmark.get("aegis_curve") or []
    naive = benchmark.get("naive_cvss_curve") or []
    max_step = max(
        max((int(p.get("step", 0)) for p in aegis), default=1),
        max((int(p.get("step", 0)) for p in naive), default=1),
        1,
    )
    w, h = 640, 220
    pad_l, pad_r, pad_t, pad_b = 48, 24, 24, 38
    pw, ph = w - pad_l - pad_r, h - pad_t - pad_b

    def pts(curve: list) -> str:
        coords = []
        for pt in curve:
            x = pad_l + (float(pt.get("step", 0)) / max_step) * pw
            y = pad_t + (1.0 - min(100.0, max(0.0, float(pt.get("risk_remaining_pct", 0.0)))) / 100.0) * ph
            coords.append(f"{x:.1f},{y:.1f}")
        return " ".join(coords)

    grid = []
    for pct in (0, 25, 50, 75, 100):
        y = pad_t + (1.0 - pct / 100.0) * ph
        grid.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{w - pad_r}" y2="{y:.1f}" stroke="#e2e6ec" stroke-width="1"/>')
        grid.append(f'<text x="{pad_l - 8}" y="{y + 4:.1f}" text-anchor="end" font-size="11" fill="#5b6475">{pct}%</text>')

    x_ticks = []
    for s in range(0, max_step + 1):
        x = pad_l + (s / max_step) * pw
        x_ticks.append(f'<text x="{x:.1f}" y="{h - 14}" text-anchor="middle" font-size="11" fill="#5b6475">{s}</text>')

    return (
        f'<svg viewBox="0 0 {w} {h}" role="img" aria-label="Attack-path risk reduction benchmark" '
        f'style="width:100%;height:auto;background:#fff;border:1px solid #e2e6ec;border-radius:10px">'
        + "".join(grid)
        + "".join(x_ticks)
        + f'<polyline fill="none" stroke="#b00020" stroke-width="2.5" stroke-dasharray="6,4" points="{pts(naive)}"/>'
        + f'<polyline fill="none" stroke="#1565c0" stroke-width="3" points="{pts(aegis)}"/>'
        + f'<text x="{pad_l + pw / 2:.1f}" y="{h - 1}" text-anchor="middle" font-size="11" fill="#5b6475">Patches Applied</text>'
        + '<rect x="380" y="6" width="12" height="3" fill="#1565c0"/>'
        + '<text x="396" y="11" font-size="11" fill="#1d2330">AegisGraph Choke-Point Order</text>'
        + '<rect x="380" y="18" width="12" height="3" fill="#b00020"/>'
        + '<text x="396" y="23" font-size="11" fill="#1d2330">Naive CVSS-First Order</text>'
        + "</svg>"
    )


def render_aegis_json(rep: dict) -> str:
    return json.dumps(rep, indent=2, ensure_ascii=True)


def render_aegis_markdown(rep: dict) -> str:
    m = rep.get("meta", {})
    s = rep.get("summary", {})
    b = rep.get("benchmark", {})
    lines = [
        f"# AegisGraph Report — {md(m.get('name', 'Assessment'))}",
        "",
        f"Generated: `{md(m.get('generated_at', ''))}` | Intel feed: `{md(m.get('intel_feed', 'offline'))}` | "
        f"Validation: `{md(m.get('validation_mode', 'none'))}`",
        "",
        "## Executive Metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Attack Paths to Crown Jewels | **{s.get('attack_paths', 0)}** |",
        f"| Crown Jewels Exposed | **{s.get('exposed_crown_jewels', 0)} / {s.get('crown_jewels', 0)}** |",
        f"| Choke Points to Zero Exposure | **{b.get('aegis_steps_to_zero', 0)}** (vs {b.get('naive_cvss_steps_to_zero', 0)} naive CVSS-first) |",
        f"| Patch Effort Reduction | **{b.get('patch_reduction_pct', 0.0)}%** |",
        f"| Unreachable Finding Noise Dropped | **{b.get('noise_reduction_pct', 0.0)}%** ({b.get('isolated_findings', 0)}/{b.get('total_findings', 0)}) |",
        f"| KEV-Enriched Findings | **{s.get('kev_findings', 0)}** |",
        "",
        "## Priority Choke Points (Fix These First)",
        "",
        "| Rank | Paths Broken | Cumulative % | KEV | Action |",
        "|---:|---:|---:|---|---|",
    ]
    for cp in rep.get("choke_points", []):
        lines.append(
            f"| {cp['rank']} | {cp['paths_eliminated']} | {cp['cumulative_coverage_pct']:.1f}% "
            f"| {'YES' if cp.get('has_kev') else 'no'} | {md(cp['title'])} |"
        )
    lines.extend(["", "## Attack Paths", ""])
    for p in rep.get("attack_paths", [])[:25]:
        lines.append(
            f"- **{md(p['id'])}** (`{md(p['validation_status'])}`, risk **{p['risk_score']}**, "
            f"KEV: `{'yes' if p.get('has_kev') else 'no'}`): `{md(p['signature'])}`"
        )
    if rep.get("mermaid"):
        lines.extend(["", "## Attack Graph Diagram", "", "```mermaid", rep["mermaid"], "```"])
    return "\n".join(lines) + "\n"


def render_aegis_html(rep: dict) -> str:
    m = rep.get("meta", {})
    s = rep.get("summary", {})
    b = rep.get("benchmark", {})
    css = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--muted:#5b6475;--line:#e2e6ec;--accent:#1565c0;--crit:#b00020;--ok:#2e7d32;--warn:#b26a00}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif}
main{max-width:980px;margin:0 auto;padding:28px 18px 64px}
h1{font-size:1.85rem;margin:.1em 0}h2{margin:1.8em 0 .6em;border-bottom:2px solid var(--line);padding-bottom:.25em;font-size:1.3rem}
.muted{color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin:16px 0}
.kpi{background:var(--card);border:1px solid var(--line);border-top:4px solid var(--accent);border-radius:10px;padding:12px;text-align:center}
.kpi.crit{border-top-color:var(--crit)}.kpi.ok{border-top-color:var(--ok)}.kpi b{display:block;font-size:1.65rem}
.kpi span{font-size:.82rem;color:var(--muted)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);font-size:.9rem}
th,td{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{background:#eef1f5}
.pill{display:inline-block;padding:2px 8px;border-radius:99px;font-size:.72rem;font-weight:700;color:#fff;text-transform:uppercase}
.p-kev,.p-confirmed{background:var(--crit)}.p-partial{background:var(--warn)}.p-blocked{background:var(--ok)}.p-theoretical{background:#546e7a}
code{background:#eef1f5;padding:1px 5px;border-radius:4px;font-size:.85em;word-break:break-all}
pre{background:#1e293b;color:#f8fafc;padding:14px;border-radius:10px;overflow-x:auto;font-size:.82rem}
"""
    kev_badge = '<span class="pill p-kev">KEV</span>'
    cp_rows = "".join(
        f"<tr><td>{esc(cp['rank'])}</td>"
        f"<td><strong>{esc(cp['title'])}</strong><br><span class='muted'>{esc(cp['summary'])}</span></td>"
        f"<td>{esc(cp['action_type'])}</td>"
        f"<td>{esc(cp['paths_eliminated'])}</td>"
        f"<td>{esc(cp['cumulative_coverage_pct'])}%</td>"
        f"<td>{kev_badge if cp.get('has_kev') else '-'}</td></tr>"
        for cp in rep.get("choke_points", [])
    )
    path_rows = "".join(
        f"<tr><td>{esc(p['id'])}</td>"
        f"<td><span class='pill p-{esc(p['validation_status'])}'>{esc(p['validation_status'])}</span></td>"
        f"<td><strong>{esc(p['risk_score'])}</strong></td>"
        f"<td>{esc(p['hops'])}</td>"
        f"<td><code>{esc(p['signature'])}</code><br><span class='muted'>{esc(p.get('validation_evidence', ''))}</span></td></tr>"
        for p in rep.get("attack_paths", [])[:40]
    )
    empty_cp = '<tr><td colspan="6">No attack paths found.</td></tr>'
    empty_path = '<tr><td colspan="5">No attack paths discovered.</td></tr>'
    parts: List[str] = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">",
        f"<title>AegisGraph Report - {esc(m.get('name', 'Assessment'))}</title>",
        f"<style>{css}</style></head><body><main>",
        f"<h1>AegisGraph Exposure &amp; Attack-Path Report</h1>",
        f"<p class='muted'>{esc(m.get('name', ''))} &middot; Generated {esc(m.get('generated_at', ''))} &middot; "
        f"Intel: {esc(m.get('intel_feed', 'offline'))} &middot; Validation: {esc(m.get('validation_mode', 'none'))}</p>",
        "<div class='grid'>",
        f"<div class='kpi crit'><b>{esc(s.get('attack_paths', 0))}</b><span>Attack Paths</span></div>",
        f"<div class='kpi crit'><b>{esc(s.get('exposed_crown_jewels', 0))}/{esc(s.get('crown_jewels', 0))}</b><span>Crown Jewels Exposed</span></div>",
        f"<div class='kpi ok'><b>{esc(b.get('aegis_steps_to_zero', 0))} vs {esc(b.get('naive_cvss_steps_to_zero', 0))}</b><span>Choke Points vs CVSS</span></div>",
        f"<div class='kpi ok'><b>{esc(b.get('patch_reduction_pct', 0))}%</b><span>Patch Reduction</span></div>",
        f"<div class='kpi'><b>{esc(b.get('noise_reduction_pct', 0))}%</b><span>Noise Filtered</span></div>",
        f"<div class='kpi crit'><b>{esc(s.get('kev_findings', 0))}</b><span>KEV Findings</span></div>",
        "</div>",
        "<h2>Benchmark: Choke-Point Order vs. Naive CVSS-First</h2>",
        _benchmark_svg(b),
        f"<p class='muted'>AegisGraph eliminates 100% of crown-jewel attack paths in <strong>{esc(b.get('aegis_steps_to_zero', 0))}</strong> "
        f"targeted fix(es), compared to <strong>{esc(b.get('naive_cvss_steps_to_zero', 0))}</strong> fixes under naive CVSS-first patching.</p>",
        "<h2>Priority Choke Points</h2>",
        "<table><thead><tr><th>#</th><th>Remediation</th><th>Type</th><th>Broken</th><th>Cumul.</th><th>KEV</th></tr></thead>",
        f"<tbody>{cp_rows or empty_cp}</tbody></table>",
        "<h2>Attack Paths to Crown Jewels</h2>",
        "<table><thead><tr><th>ID</th><th>Status</th><th>Risk</th><th>Hops</th><th>Path &amp; Evidence</th></tr></thead>",
        f"<tbody>{path_rows or empty_path}</tbody></table>",
        "<h2>Mermaid Graph Source</h2>",
        f"<pre>{esc(rep.get('mermaid', ''))}</pre>",
        "</main></body></html>",
    ]
    return "\n".join(parts)
