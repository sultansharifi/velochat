# Infrastructure Configuration for 1,000 Users

Status: Phase 0 design. Not provisioned.

## 1. Capacity assumptions (to be replaced by measured data in Phase 6)

| Metric | Assumption | Derived load |
|---|---|---|
| Registered users | 1,000 | ~2,000 devices (avg 2) |
| Daily active | 30 % → 300 | |
| Peak concurrent WebSockets | 15 % of devices → ~300 | trivial for one tokio process |
| Messages / DAU / day | 60 | 18,000 msgs/day; with per-device fan-out ≈ 40,000 envelopes/day; peak ≈ 5 envelopes/s |
| Envelope size (padded) | ≤ 2 KiB | ≤ 80 MB/day transient; deleted on ACK |
| Media per DAU / day | 3 files × 1.5 MB | ≈ 1.35 GB/day uploaded; with 30-day attachment TTL ≈ 40 GB stored + backups |
| Calls | 1:1 mostly; 10 % via TURN relay; ≤ 10 concurrent relayed video calls at peak | 1.5 Mbit/s each way → ≤ 30 Mbit/s peak |
| Relay traffic / month | 2,000 relayed call-min/day × 22.5 MB/min (in+out) | ≈ 1.35 TB/month (within included traffic) |

## 2. Topology

```mermaid
flowchart LR
  Internet((Internet)) --> FW[Provider firewall<br/>443/tcp, 3478 udp/tcp, 5349, 7881, UDP media range]
  FW --> APP
  FW --> MEDIA
  subgraph VPC["Private network 10.0.0.0/24"]
    APP[app-1<br/>Caddy + Rust monolith<br/>+ Prometheus/Grafana/Loki]
    DB[db-1<br/>PostgreSQL 16 + pgBackRest<br/>no public IPv4]
    MEDIA[media-1<br/>LiveKit + coturn]
    MON[sec-1<br/>Wazuh manager<br/>no public IPv4]
  end
  APP --> DB
  APP --> OBJ[(Object storage: encrypted media)]
  DB --> OFF[(Off-site backup<br/>other provider, object lock)]
  ADMIN[Admin laptop + hardware key] -->|WireGuard/Tailscale| VPC
```

| Node | Suggested size (Hetzner Cloud, EU) | Role |
|---|---|---|
| app-1 | CX33 (4 vCPU / 8 GB) | Caddy, API monolith, metrics/log stack |
| db-1 | CX33 (4 vCPU / 8 GB) + 100 GB volume | PostgreSQL; private IP only |
| media-1 | CX23 (2 vCPU / 4 GB) | LiveKit SFU + coturn; public IPv4 needed |
| sec-1 | CX33 (4 vCPU / 8 GB) | Wazuh manager (needs ~8 GB); private only |

Note: Hetzner "CX" (shared, cost-optimised) plans were reported out of stock at times in Oct 2026; CPX equivalents cost ~3–4× more (see cost sheet). Provider choice is not locked: any EU provider with private networking and DDoS filtering works.

## 3. Hardening baseline (all nodes)
Ubuntu 24.04 LTS · CIS Level 1 · SSH key-only, `PermitRootLogin no`, `PasswordAuthentication no`, SSH reachable only over WireGuard · `unattended-upgrades` for security · `auditd` · nftables default-deny inbound + provider firewall · Docker rootless or userns-remap, read-only containers, `no-new-privileges`, memory/CPU limits · time sync · no unnecessary packages.

## 4. Availability targets at stage 1
| Item | Target |
|---|---|
| RTO | 4 hours (rebuild from IaC + restore) |
| RPO | 15 minutes (continuous WAL archiving) |
| Full backup | daily, 30-day retention; weekly kept 12 weeks |
| Restore test | monthly automated, quarterly manual drill |
| Failover | manual at stage 1 (documented runbook) |

## 5. Scaling path

| Trigger (measured) | Action |
|---|---|
| p95 API latency > 200 ms or CPU > 60 % sustained | Second app instance + load balancer (stage 2) |
| DB CPU > 60 % or connections > 70 % | Dedicated vCPU DB, read replica, PgBouncer |
| > 50 concurrent relayed calls | Separate TURN nodes, LiveKit cluster with Redis |
| > 100k users | Partition `delivery.envelopes` by recipient hash; extract delivery service; multi-AZ |
| > 1M users | Regional edges, automated failover, dedicated KT service, consider Cassandra/Scylla-style store for queue |

Security controls are never removed for performance; capacity is added instead.
