# AegisGraph — Attack-Path Exposure Management & Closed-Loop Remediation

**AegisGraph** extends **VulnPipe** from flat vulnerability reporting into an end-to-end **Purple-Team exposure-management platform** using pure Python standard library (3.9+) with optional Neo4j export, live CISA KEV/EPSS enrichment, and an isolated Docker lab.

```
VulnPipe (Nmap/OpenVAS) ──┐
Trivy (Container/OS)    ──┼─► Unified Attack Graph ─► CISA KEV + EPSS ─► Choke-Point Solver
Topology & IAM JSON     ──┘         │                                            │
                                    ▼                                            ▼
                             Safe Validation                          Remediation Pack
                           (simulate / private TCP)            (Runbook, Ansible, UFW, TF)
                                    │                                            │
                                    └──────────► Re-Scan & Diff Proof ◄──────────┘
                                                  (SHA-256 Audit Chain)
```

## Quick Start (Zero Extra Dependencies)

Run the full end-to-end demo (multi-source ingestion, offline KEV/EPSS enrichment, attack-path discovery, safe validation, choke-point optimization vs. naive CVSS-first benchmark, remediation pack, Neo4j Cypher export, hash-chained audit trail, and Before → After proof diff):

```bash
python -m vulnpipe aegis demo
# or standalone:
python -m vulnpipe.aegisgraph demo
```

Outputs land in `reports/aegis-demo-<timestamp>/` (mode `0700`/`0600`):

| File | Purpose |
|---|---|
| `aegis_report.html` | Self-contained zero-JS CSP dashboard with inline SVG benchmark chart |
| `aegis_report.md` | Markdown report with Mermaid flowchart |
| `aegis_report.json` | Full graph, paths, choke points, validation results, benchmark metrics |
| `aegis_graph.cypher` | Ready-to-import Neo4j Cypher graph script |
| `aegis_after_report.json` | Post-remediation graph snapshot (demo) |
| `aegis_diff_proof.json` | Closed-loop Before vs. After attack-path reduction proof |
| `remediation/remediation_plan.md` | Approval-gated engineering runbook |
| `remediation/ansible_hardening.yml` | Check-mode-safe Ansible hardening playbook |
| `remediation/firewall_rules.sh` | Dry-run-default firewall snippets |
| `remediation/terraform_sg_patch.tf` | Least-privilege security group & IAM suggestions |
| `audit_chain.jsonl` | Tamper-evident SHA-256 hash-chained audit log |

## CLI Commands

```bash
# Analyze your own VulnPipe report + Trivy + topology/IAM JSON
python -m vulnpipe aegis analyze reports/scan-*/findings.json \
  --trivy-json samples/aegisgraph/trivy_sample.json \
  --topology samples/aegisgraph/topology.json \
  --validate simulate

# Compare Before vs. After (CI gate: exits 1 on regression)
python -m vulnpipe aegis diff before/aegis_report.json after/aegis_report.json --fail-on-regression

# Verify tamper-evident SHA-256 audit log chain
python -m vulnpipe aegis verify-audit reports/aegis-demo-*/audit_chain.jsonl

# Start hardened local REST API (bearer token required)
# PowerShell: $env:AEGISGRAPH_API_TOKEN='replace-with-strong-random-token'
python -m vulnpipe aegis serve --host 127.0.0.1 --port 8787
```

## REST API Endpoints

- `GET /health` — unauthenticated health probe
- `GET /api/v1/demo` — full demo analysis JSON (Bearer auth)
- `POST /api/v1/analyze` — analyze `{vulnpipe_report, trivy_report?, topology?, validation_mode?}` (Bearer auth)
- `POST /api/v1/diff` — compute `{baseline, current}` closed-loop diff proof (Bearer auth)

## Security & Hardening Controls

- **Zero shell execution** and strict input sanitization (reusing `vulnpipe.safety`).
- **Private/loopback scope guard** enforced for `tcp_check` validation mode (never sends exploit payloads).
- **Zero-JavaScript CSP** (`default-src 'none'; style-src 'unsafe-inline'; img-src data:`) on `aegis_report.html` with pure SVG benchmark chart.
- **Tamper-evident audit trail** using SHA-256 hash chaining (`verify-audit` detects line edits, deletions, or reordering).
- **Fail-closed API auth** using constant-time `hmac.compare_digest` bearer-token verification and 20 MB body cap.
- **Check-mode / dry-run remediation** artifacts requiring explicit human review before execution.

## Load into Neo4j

```bash
cypher-shell -u neo4j -p <password> < reports/aegis-demo-*/aegis_graph.cypher
```

Sample query to inspect shortest paths to crown jewels:
```cypher
MATCH p = shortestPath((e:Internet)-[*..8]->(j:CrownJewel))
RETURN p;
```

## Practice Lab

See [lab/README.md](lab/README.md) for the isolated multi-tier `docker-compose.aegis.yml` lab.
