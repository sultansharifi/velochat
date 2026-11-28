# Technology Stack Evaluation

Status: Phase 0. Choices are recommendations recorded as ADRs; Phase 1 starts with spikes
that can overturn them if a gate fails.

## 1. Backend language

| Criterion | Rust | Go | Node/TS (current) |
|---|---|---|---|
| Memory safety | Yes | Yes (GC) | Yes (GC), large dependency tree |
| Shares code with crypto core (libsignal/OpenMLS are Rust) | **Native** | via cgo | via native addons |
| Concurrency for WebSockets | tokio — excellent | goroutines — excellent | good |
| Supply-chain surface | moderate (crates.io, `cargo-vet`/`cargo-deny`) | small stdlib-heavy | very large (npm) |
| Team learning curve | steep | gentle | none |
| **Decision** | **Selected** (ADR-002) | strong runner-up | not for the security core |

Framework: `axum` + `tokio` + `sqlx` (compile-time checked, parameterised SQL) + `tower` middleware for limits/timeouts.

## 2. Client

| Option | Pros | Cons | Decision |
|---|---|---|---|
| **Flutter UI + Rust core** (`flutter_rust_bridge`) | One UI codebase for Android/iOS/desktop; all crypto in one audited Rust core | Bridge layer must be reviewed; Flutter plugins are a supply-chain risk | **Selected** (ADR-004) |
| Native Kotlin + Swift with official libsignal bindings | Most battle-tested path (what Signal does) | Two UI codebases, double cost | Fallback if bridge spike fails |
| React web (current) | Exists today | Browser E2EE trusts the server to deliver honest JS on every load; no OS keystore; XSS = key theft | Web client deferred to after Phase 5, labelled "reduced assurance" |
| React Native | JS ecosystem | Same JS supply-chain risk; crypto still native | Rejected |

## 3. Data & infrastructure

| Need | Choice | Why | Alternatives considered |
|---|---|---|---|
| Database | **PostgreSQL 16** self-managed on private network | Mature RLS/roles, logical backups, pgaudit | Supabase (rejected for core: direct-from-browser PostgREST makes every column an API; vendor holds data) |
| Cache/presence | none at stage 1; Redis/Valkey at stage 2 | avoid complexity | — |
| Object storage | S3-compatible (Backblaze B2 or Hetzner Object Storage) | stores ciphertext only, so vendor sees nothing readable | MinIO self-hosted (more ops burden) |
| Reverse proxy | **Caddy** | automatic TLS, small config | Nginx |
| Calls | **LiveKit** (Apache-2.0) self-hosted + **coturn** | SFU with E2EE support | Jitsi (heavier), mediasoup (lower-level) |
| Secrets | SOPS + age at stage 1 → HashiCorp Vault/OpenBao at stage 2 | simple, auditable | cloud KMS (adds a vendor) |
| Host OS | Ubuntu Server 24.04 LTS, CIS Level 1 hardening | LTS support, unattended-upgrades | Debian 12 |
| Containers | Docker with rootless/userns, read-only FS, seccomp default, no privileged | isolation | Podman |
| Monitoring | Prometheus + Grafana + Loki (no content), Wazuh agent, Falco (stage 2) | open source, self-hosted, no data to vendors | SaaS APM (rejected: data egress) |
| CI | GitHub Actions with SHA-pinned actions, OIDC, Sigstore/cosign signing, SLSA provenance | already on GitHub | — |

## 4. Library vetting gate (applies to every dependency)
Licence compatible (AGPL decision pending) · maintained (commit in last 6 months, security policy) ·
audit history recorded · no install scripts unless reviewed · pinned version + lockfile · `cargo-deny`/`osv-scanner` clean ·
justification line in `SBOM` notes. Unknown or single-maintainer crypto libraries are rejected.
