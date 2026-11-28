# Monthly Infrastructure Cost — 1,000 users

Prepared 2026-11-28. Prices are monthly, **excluding VAT**, in USD.

**Source quality:** Hetzner prices are the post-15-June-2026 list as reported by two
secondary sources (ployz.dev "Hetzner pricing in 2026", updated 14 Nov 2026; northflank.com
"Hetzner cloud server price increases", 17 Jun 2026) — EUR figures agree between both; USD from ployz.dev.
Backblaze B2 from backblaze.com/cloud-storage/pricing (read 2026-11-28).
Rows marked **estimate** are not from a current price list. **Re-check every row on the
provider's own site before ordering.**

## 1. Recommended configuration (Hetzner CX, EU region)

| Item | Spec | USD / month | Source |
|---|---|---|---|
| Main server `app-1` | CX33, 4 vCPU / 8 GB, incl. IPv4 | 10.59 | ployz.dev |
| Database `db-1` | CX33, no public IPv4 | 9.99 | ployz.dev |
| Call server `media-1` (LiveKit + coturn) | CX23, 2 vCPU / 4 GB, incl. IPv4 | 7.09 | ployz.dev |
| Security monitoring `sec-1` (Wazuh) | CX33, no public IPv4 | 9.99 | ployz.dev |
| DB block storage | 100 GB volume | 7.67 | ployz.dev (Apr-2026 list; may have changed) |
| Provider server backups (snapshots) | 20 % of server prices | 7.29 | ployz.dev (Hetzner billing FAQ) |
| Object storage for encrypted media | Backblaze B2, ~40 GB (first 10 GB free; $6.95/TB) | 0.50 | backblaze.com |
| Off-site encrypted backups | Backblaze B2, separate account, ~100 GB with object lock | 1.00 | backblaze.com |
| Network traffic | ≥ 20 TB/server included in EU; expected < 2 TB | 0.00 | ployz.dev (overage €1/TB) |
| Domain | .com/.app equivalent | ~1.25 | **estimate** (~$15/yr) |
| Transactional email (security notices) | low volume | ~2.00 | **estimate** |
| Authentication services | Self-hosted passkeys; **no SMS** | 0.00 | design choice |
| Monitoring | Prometheus/Grafana/Loki self-hosted on app-1 | 0.00 | open source |
| Security services | Provider DDoS filtering (included); external uptime/port-scan free tier | 0.00 | **estimate** |
| **Total** | | **≈ 57.4** | |

Budget target was $100–150. The remaining ~$45–90 is held as headroom for: a dedicated-vCPU
DB if needed, a second backup region, CDN in front of HTTP, or price changes.

## 2. If CX plans are unavailable (reported out of stock Oct 2026)
Using CPX equivalents (CPX32 ×3 + CPX22) the servers alone are ≈ $150/month; total ≈ $185.
Budget-preserving options, in order: (1) fold Wazuh manager into app-1 and use agents only → ≈ $143;
(2) use another EU provider with comparable shared plans; (3) Hetzner dedicated server
(not priced here — check current Server Auction / AX list). **Do not** drop backups or monitoring to save money;
drop features (e.g. postpone group video, Phase 4) instead.

## 3. One-off and annual costs (not infrastructure)

| Item | Cost | Source |
|---|---|---|
| Apple Developer Program | $99 / year | Apple (long-standing price; verify) |
| Google Play developer registration | $25 one-time | Google (verify) |
| 2–3 FIDO2 hardware keys for admins | ~$50–60 each | **estimate** |

## 4. People and assurance costs (reported separately, rough ranges)

| Item | Range | Basis |
|---|---|---|
| Independent cryptographic design + implementation review | $30k – $150k | **estimate**; scope-dependent, get ≥2 quotes (e.g. firms that audited OpenMLS/libsignal-based apps) |
| Penetration test (API + mobile) before launch | $10k – $40k | **estimate** |
| Development Phases 1–4 (2 senior engineers) | ~12–18 person-months | **estimate**, based on roadmap scope |
| Ongoing maintenance & on-call | ~0.5 FTE | **estimate** |
| Bug-bounty / disclosure rewards | $0 – $5k/yr initially | **estimate** |

These are planning ranges, not quotes. The release gate requires the independent review regardless of cost;
if budget is short, the plan reduces features, not the review.
