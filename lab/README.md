# AegisGraph Isolated Practice Lab

Safe multi-tier Docker lab for exercising **VulnPipe + AegisGraph** end-to-end without touching any external network.

## Topology
```
localhost:8088 -> dmz-gateway (nginx) -> internal-api (http) -> crown-jewel-db (redis)
```

## Quick Start
```bash
docker compose -f lab/docker-compose.aegis.yml up -d
docker compose -f lab/docker-compose.aegis.yml ps
```

## Optional: Scan with Trivy & Feed into AegisGraph
```bash
trivy image --format json -o lab/trivy_gateway.json nginx:1.25-alpine
python -m vulnpipe aegis analyze reports/demo-*/findings.json \
  --trivy-json lab/trivy_gateway.json \
  --topology samples/aegisgraph/topology.json \
  --validate simulate
```

## Teardown
```bash
docker compose -f lab/docker-compose.aegis.yml down -v
```
