# ADR-007: Stage-1 hosting on an EU VPS provider with off-site backups at a second provider

Status: Proposed · 2026-11-28

## Decision
Hetzner Cloud (EU) for compute (cost ≈ $57/month, INFRASTRUCTURE_COST.md); Backblaze B2 for encrypted media and,
in a separate account with object lock, for backups. Both providers store ciphertext only.

## Consequences
Cheap and simple; provider lock-in limited by IaC and S3-compatible storage. Target-country legal review still required
(SR-V06 / privacy policy) before launch.
