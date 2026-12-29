"""Render the report dict as HTML (for the owner), Markdown, and JSON (for tools).

Security: scan data is attacker-controlled (a device banner can contain
"<script>"). EVERY dynamic value goes through esc() for HTML or md() for
Markdown, the HTML contains no JavaScript at all, and a strict
Content-Security-Policy meta tag blocks scripts and remote resources even if
something were to slip through.
"""

from __future__ import annotations

import csv
import html
import io
import json
import re
from typing import List

SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def md(value) -> str:
    """Make a value safe inside a Markdown table cell / paragraph."""
    text = "" if value is None else str(value)
    text = re.sub(r"\s+", " ", text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for ch in ("\\", "`", "|", "[", "]", "*", "_", "#"):
        text = text.replace(ch, "\\" + ch)
    return text


def _where(a: dict) -> str:
    name = f" ({a['hostname']})" if a.get("hostname") else ""
    port = f", port {a['port']}" if a.get("port") else ""
    return f"{a['host']}{name}{port}"


def render_json(rep: dict) -> str:
    return json.dumps(rep, indent=2, ensure_ascii=True)


# --------------------------------------------------------------------------- HTML

_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--muted:#5b6475;--line:#e2e6ec;
--critical:#b00020;--high:#d84315;--medium:#b26a00;--low:#1565c0;--info:#546e7a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:16px/1.55 system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif}
main{max-width:920px;margin:0 auto;padding:24px 18px 64px}
h1{font-size:1.9rem;margin:.2em 0}h2{font-size:1.35rem;margin:2em 0 .6em;border-bottom:2px solid var(--line);padding-bottom:.25em}
h3{margin:0;font-size:1.1rem}.muted{color:var(--muted)}.small{font-size:.9rem}
.hero{display:flex;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px;margin-top:16px}
.grade{flex:none;margin-right:22px;width:96px;height:96px;border-radius:50%;text-align:center;line-height:96px;font-size:3.2rem;font-weight:800;color:#fff}
.g-A,.g-B{background:#2e7d32}.g-C{background:#b26a00}.g-D{background:#d84315}.g-F{background:#b00020}
.counts{display:flex;flex-wrap:wrap;margin:16px -5px}
.count{flex:1 1 90px;margin:5px;background:var(--card);border:1px solid var(--line);border-top:5px solid var(--info);border-radius:10px;padding:10px;text-align:center}
.count b{display:block;font-size:1.7rem}.count span{font-size:.85rem;color:var(--muted)}
.c-critical{border-top-color:var(--critical)}.c-high{border-top-color:var(--high)}.c-medium{border-top-color:var(--medium)}.c-low{border-top-color:var(--low)}
.card{background:var(--card);border:1px solid var(--line);border-left:6px solid var(--info);border-radius:10px;padding:16px 18px;margin:14px 0;break-inside:avoid}
.card.s-critical{border-left-color:var(--critical)}.card.s-high{border-left-color:var(--high)}.card.s-medium{border-left-color:var(--medium)}.card.s-low{border-left-color:var(--low)}
.badge{display:inline-block;color:#fff;font-size:.72rem;font-weight:700;letter-spacing:.05em;text-transform:uppercase;padding:2px 8px;border-radius:99px;margin-right:8px;vertical-align:middle;background:var(--info)}
.b-critical{background:var(--critical)}.b-high{background:var(--high)}.b-medium{background:var(--medium)}.b-low{background:var(--low)}
.meta{margin:.4em 0 .8em;color:var(--muted);font-size:.92rem}
dl{margin:0}dt{font-weight:700;margin-top:.7em}dd{margin:.1em 0 0}
.notice{background:#fff4e5;border:1px solid #ffcc80;border-radius:10px;padding:12px 16px;margin:16px 0}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);font-size:.92rem}
th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}th{background:#eef1f5}
.tablewrap{overflow-x:auto}details{margin-top:.8em}summary{cursor:pointer;color:var(--muted)}
code{background:#eef1f5;padding:1px 5px;border-radius:4px;font-size:.88em;word-break:break-all}
ul.tight{margin:.3em 0;padding-left:1.2em}
@media(max-width:600px){.hero{flex-direction:column;text-align:center}}
@media print{body{background:#fff}.card,.hero,.count{box-shadow:none}details{display:block}details>*{display:block}}
"""


def _card(i: dict) -> str:
    sev = i["severity"].lower()
    n = len(i["affected"])
    where = "".join(f"<li>{esc(_where(a))}</li>" for a in i["affected"][:12])
    if n > 12:
        where += f"<li>...and {n - 12} more (see the technical appendix)</li>"
    likely = ' <span class="muted">(likely - please verify)</span>' if i["likely_only"] else ""
    cves = ", ".join(esc(c) for c in i["cves"]) or "none listed"
    related = ""
    if i.get("related_findings"):
        items = "".join(
            f"<li><strong>{esc(r['title'])}</strong>: {esc(r['what_to_do'])}</li>" for r in i["related_findings"]
        )
        related = f"<dt>Also on the same service</dt><dd><ul class='tight'>{items}</ul></dd>"
    tech = esc(i["technical_details"]) or "No additional detail."
    return f"""
<article class="card s-{esc(sev)}" id="{esc(i['id'])}">
  <h3><span class="badge b-{esc(sev)}">{esc(i['severity'])}</span>{esc(i['title'])}{likely}</h3>
  <p class="meta">{esc(i['id'])} &middot; Affects {n} device{'s' if n != 1 else ''} &middot; <strong>Fix: {esc(i['urgency'])}</strong></p>
  <dl>
    <dt>What we found</dt><dd>{esc(i['what_we_found'])}</dd>
    <dt>Why it matters</dt><dd>{esc(i['why_it_matters'])}</dd>
    <dt>What to do</dt><dd>{esc(i['what_to_do'])}</dd>
    <dt>Where</dt><dd><ul class="tight">{where}</ul></dd>
    {related}
  </dl>
  <details><summary>Technical details (for your IT person)</summary>
    <p class="small">CVSS score: <strong>{esc(i['cvss'])}</strong> &middot; Vector: <code>{esc(i['cvss_vector'] or 'n/a')}</code><br>
    CVE references: {cves}<br>Detected by: {esc(', '.join(i['sources']))} &middot; Confidence: {esc(i['confidence'])}%</p>
    <p class="small">{tech}</p>
  </details>
</article>"""


def render_html(rep: dict) -> str:
    m, s = rep["meta"], rep["summary"]
    by_id = {i["id"]: i for i in rep["issues"]}
    out: List[str] = []
    out.append(
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<meta name='robots' content='noindex'>"
        f"<title>Network Security Report - {esc(m['business'])}</title><style>{_CSS}</style></head><body><main>"
    )
    out.append(
        f"<p class='muted small'>Network security check &middot; {esc(m['generated_at'])}</p>"
        f"<h1>{esc(m['business'])}: Network Security Report</h1>"
    )

    if m["notes"] or not (m["nmap_ran"] or m["openvas_ran"]):
        notes = "".join(f"<li>{esc(n)}</li>" for n in m["notes"])
        out.append(f"<div class='notice'><strong>This report is incomplete.</strong><ul class='tight'>{notes}</ul></div>")

    urgent = s["urgent_issues"]
    headline = (
        f"We found <strong>{s['total_issues']}</strong> issue{'s' if s['total_issues'] != 1 else ''} across "
        f"<strong>{s['devices_found']}</strong> devices"
        + (f", <strong>{urgent}</strong> of them serious (High or Critical)." if urgent else ", none of them serious.")
    )
    out.append(
        f"<section class='hero'><div class='grade g-{esc(s['grade'])}' aria-label='Overall grade {esc(s['grade'])}'>{esc(s['grade'])}</div>"
        f"<div><h2 style='margin:0;border:0'>{esc(s['grade_text'])}</h2><p>{headline}</p></div></section>"
    )
    out.append("<div class='counts'>")
    for sev in SEV_ORDER:
        out.append(f"<div class='count c-{sev.lower()}'><b>{esc(s['counts'].get(sev, 0))}</b><span>{sev}</span></div>")
    out.append("</div>")

    out.append("<h2>Fix these first</h2>")
    if rep["priorities"]:
        out.append("<p>If you only have time for a few things, do these, in this order.</p>")
        out.extend(_card(by_id[p]) for p in rep["priorities"])
    else:
        out.append("<p>Nothing needs urgent attention. Well done. Keep your software updated and repeat this check regularly.</p>")

    rest = [i for i in rep["issues"] if i["id"] not in set(rep["priorities"])]
    if rest:
        out.append("<h2>Everything else we found</h2>")
        out.extend(_card(i) for i in rest if i["severity"] != "Info")
        info = [i for i in rest if i["severity"] == "Info"]
        if info:
            out.append("<p class='muted'>Informational items (no action needed): " + esc("; ".join(i["title"] for i in info)) + "</p>")

    out.append("<h2>Devices we found</h2><div class='tablewrap'><table><tr><th>Address</th><th>Name</th><th>Services visible</th><th>Worst issue</th></tr>")
    for h in rep["hosts"]:
        svcs = ", ".join(f"{x['name'] or 'unknown'} ({x['port']})" for x in h["services"]) or "-"
        out.append(
            f"<tr><td>{esc(h['address'])}</td><td>{esc(h['hostname'] or '-')}</td><td>{esc(svcs)}</td><td>{esc(h['worst'])}</td></tr>"
        )
    out.append("</table></div>")

    out.append("<h2>What this check covered</h2>")
    out.append(
        f"<p class='small'>Scope: {esc(', '.join(m['scope']) or 'imported scan results')}<br>"
        f"Scan depth: {esc(m['profile'] or 'n/a')} &middot; Authorised by: {esc(m['authorized_by'] or 'n/a')}<br>"
        f"Tools: {'Nmap' if m['nmap_ran'] else ''}{' + ' if m['nmap_ran'] and m['openvas_ran'] else ''}{'OpenVAS' if m['openvas_ran'] else ''}</p>"
    )
    out.append("<h3 style='margin-top:1em'>Limits of this report</h3><ul class='tight small'>")
    out.extend(f"<li>{esc(x)}</li>" for x in rep["limitations"])
    out.append("</ul><h2>Plain-English glossary</h2><dl class='small'>")
    out.extend(f"<dt>{esc(g['term'])}</dt><dd>{esc(g['meaning'])}</dd>" for g in rep["glossary"])
    out.append("</dl>")

    out.append(
        "<h2>Technical appendix</h2><div class='tablewrap'><table><tr><th>ID</th><th>Severity</th><th>CVSS</th><th>Issue</th>"
        "<th>Affected</th><th>CVEs</th></tr>"
    )
    for i in rep["issues"]:
        aff = ", ".join(f"{a['host']}:{a['port']}" if a["port"] else a["host"] for a in i["affected"])
        out.append(
            f"<tr><td>{esc(i['id'])}</td><td>{esc(i['severity'])}</td><td>{esc(i['cvss'])}</td><td>{esc(i['title'])}</td>"
            f"<td>{esc(aff)}</td><td>{esc(', '.join(i['cves']) or '-')}</td></tr>"
        )
    out.append(f"</table></div><p class='muted small'>Generated by vulnpipe {esc(m['tool_version'])}.</p></main></body></html>")
    return "".join(out)


# --------------------------------------------------------------------------- Markdown


def render_markdown(rep: dict) -> str:
    m, s = rep["meta"], rep["summary"]
    L: List[str] = [f"# {md(m['business'])}: Network Security Report", "", f"_Generated {md(m['generated_at'])}_", ""]
    if m["notes"]:
        L += ["> **This report is incomplete.** " + md(" ".join(m["notes"])), ""]
    L += [f"## Overall grade: {md(s['grade'])}", "", md(s["grade_text"]), ""]
    L += ["| Critical | High | Medium | Low | Info |", "|---|---|---|---|---|"]
    L += ["| " + " | ".join(str(s["counts"].get(x, 0)) for x in SEV_ORDER) + " |", ""]
    L += ["## Fix these first", ""]
    if not rep["priorities"]:
        L += ["Nothing needs urgent attention.", ""]
    by_id = {i["id"]: i for i in rep["issues"]}
    for pid in rep["priorities"]:
        L += _md_issue(by_id[pid])
    L += ["## All findings", "", "| ID | Severity | CVSS | Issue | Devices | Fix within |", "|---|---|---|---|---|---|"]
    for i in rep["issues"]:
        L.append(
            f"| {md(i['id'])} | {md(i['severity'])} | {md(i['cvss'])} | {md(i['title'])} | {len(i['affected'])} | {md(i['urgency'])} |"
        )
    L += ["", "## Devices", "", "| Address | Name | Worst issue |", "|---|---|---|"]
    L += [f"| {md(h['address'])} | {md(h['hostname'] or '-')} | {md(h['worst'])} |" for h in rep["hosts"]]
    L += ["", "## Limits of this report", ""] + [f"- {md(x)}" for x in rep["limitations"]] + [""]
    return "\n".join(L)


def _md_issue(i: dict) -> List[str]:
    where = "; ".join(md(_where(a)) for a in i["affected"][:8])
    return [
        f"### {md(i['id'])} [{md(i['severity'])}] {md(i['title'])}",
        "",
        f"- **What we found:** {md(i['what_we_found'])}",
        f"- **Why it matters:** {md(i['why_it_matters'])}",
        f"- **What to do:** {md(i['what_to_do'])}",
        f"- **Fix within:** {md(i['urgency'])}",
        f"- **Where:** {where}",
    ] + [f"- **Also on the same service:** {md(r['title'])}: {md(r['what_to_do'])}" for r in i.get("related_findings", [])] + [""]


# --------------------------------------------------------------------------- CSV


def _csv_cell(value) -> str:
    """Neutralise spreadsheet formula injection for untrusted scan data."""
    text = "" if value is None else str(value)
    text = re.sub(r"\r\n|\r|\n", " ", text)
    if text and text[0] in ("=", "+", "-", "@", "\t"):
        return "'" + text
    return text


def render_csv(rep: dict) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "ID", "Severity", "CVSS", "Confidence", "Likely Only", "Title",
        "Host", "Hostname", "Port", "Protocol", "Urgency", "CVEs", "Sources",
        "What We Found", "What To Do",
    ])
    for i in rep.get("issues", []):
        affected = i.get("affected") or [{"host": "", "hostname": "", "port": "", "proto": ""}]
        cves = ", ".join(i.get("cves", []))
        sources = ", ".join(i.get("sources", []))
        for a in affected:
            writer.writerow([
                _csv_cell(i.get("id")),
                _csv_cell(i.get("severity")),
                _csv_cell(i.get("cvss")),
                _csv_cell(i.get("confidence")),
                "yes" if i.get("likely_only") else "no",
                _csv_cell(i.get("title")),
                _csv_cell(a.get("host")),
                _csv_cell(a.get("hostname")),
                _csv_cell(a.get("port") if a.get("port") is not None else ""),
                _csv_cell(a.get("proto")),
                _csv_cell(i.get("urgency")),
                _csv_cell(cves),
                _csv_cell(sources),
                _csv_cell(i.get("what_we_found")),
                _csv_cell(i.get("what_to_do")),
            ])
    return buf.getvalue()


# --------------------------------------------------------------------------- SARIF 2.1.0

_SARIF_LEVEL = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
    "Info": "note",
}


def render_sarif(rep: dict) -> str:
    meta = rep.get("meta", {})
    rules = []
    results = []
    for i in rep.get("issues", []):
        rule_id = str(i.get("id", "F-000"))
        sev = str(i.get("severity", "Info"))
        level = _SARIF_LEVEL.get(sev, "note")
        cvss = str(i.get("cvss", 0.0))
        rules.append({
            "id": rule_id,
            "name": re.sub(r"[^A-Za-z0-9_]", "", str(i.get("title", "")).title())[:64] or rule_id,
            "shortDescription": {"text": str(i.get("title", ""))},
            "fullDescription": {"text": str(i.get("what_we_found", ""))},
            "help": {"text": str(i.get("what_to_do", ""))},
            "defaultConfiguration": {"level": level},
            "properties": {
                "severity": sev,
                "security-severity": cvss,
                "cves": list(i.get("cves", [])),
                "tags": ["security", "vulnpipe", sev.lower()],
            },
        })
        affected = i.get("affected") or [{"host": "unknown", "port": None, "proto": "tcp"}]
        for a in affected:
            host = str(a.get("host", "unknown"))
            port = a.get("port")
            proto = str(a.get("proto") or "tcp")
            uri = f"{proto}://{host}:{port}" if port else f"host://{host}"
            results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{i.get('title', '')} on {_where(a)} (CVSS {cvss}). {i.get('what_to_do', '')}".strip()},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                    },
                    "logicalLocations": [{
                        "name": f"{host}:{port}" if port else host,
                        "kind": "service" if port else "host",
                    }],
                }],
            })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "vulnpipe",
                    "version": str(meta.get("tool_version", "")),
                    "informationUri": "https://github.com/vulnpipe/vulnpipe",
                    "rules": rules,
                },
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=True)


# --------------------------------------------------------------------------- Diff Markdown


def render_diff_markdown(diff: dict) -> str:
    s = diff["summary"]
    lines: List[str] = [
        "# VulnPipe Scan Comparison",
        "",
        f"- **Baseline:** {md(diff.get('baseline_business'))} ({md(diff.get('baseline_generated_at'))}) — Grade **{md(diff.get('grade_before'))}**",
        f"- **Current:** {md(diff.get('current_business'))} ({md(diff.get('current_generated_at'))}) — Grade **{md(diff.get('grade_after'))}** ({md(diff.get('trend'))})",
        "",
        "| New | Resolved | Severity Changed | Unchanged | New Hosts | Removed Hosts |",
        "|---|---|---|---|---|---|",
        f"| {s['new']} | {s['resolved']} | {s['severity_changed']} | {s['unchanged']} | {s['new_hosts']} | {s['removed_hosts']} |",
        "",
    ]
    if diff["new_findings"]:
        lines += ["## New findings", "", "| Severity | CVSS | Host | Port | Issue |", "|---|---|---|---|---|"]
        for f in diff["new_findings"]:
            lines.append(f"| {md(f['severity'])} | {md(f['cvss'])} | {md(f['host'])} | {md(f['port'] if f['port'] is not None else '-')} | {md(f['title'])} |")
        lines.append("")
    if diff["resolved_findings"]:
        lines += ["## Resolved findings", "", "| Severity | CVSS | Host | Port | Issue |", "|---|---|---|---|---|"]
        for f in diff["resolved_findings"]:
            lines.append(f"| {md(f['severity'])} | {md(f['cvss'])} | {md(f['host'])} | {md(f['port'] if f['port'] is not None else '-')} | {md(f['title'])} |")
        lines.append("")
    if diff["severity_changes"]:
        lines += ["## Severity changes", "", "| Host | Port | Issue | Before | After |", "|---|---|---|---|---|"]
        for f in diff["severity_changes"]:
            before = f"{f['severity_before']} ({f['cvss_before']})"
            after = f"{f['severity_after']} ({f['cvss_after']})"
            lines.append(f"| {md(f['host'])} | {md(f['port'] if f['port'] is not None else '-')} | {md(f['title'])} | {md(before)} | {md(after)} |")
        lines.append("")
    if not (diff["new_findings"] or diff["resolved_findings"] or diff["severity_changes"]):
        lines += ["No changes detected between the two scans.", ""]
    return "\n".join(lines)
