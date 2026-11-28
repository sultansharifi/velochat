# Risk Register (Phase 0)

| ID | Risk | Severity | Owner | Decision | Review |
|---|---|---|---|---|---|
| R-LEG-01 | Current Velochat: plaintext storage, tampering, membership takeover, public media (F-01–F-06) | Critical | Owner | **Open** — Phase 0.5 hotfix proposed; tell users chats are not E2EE | Now |
| R-LEG-02 | Committed TURN credentials (F-07) | High | Owner | **Open** — rotate immediately | Now |
| R-LIC-01 | libsignal AGPL-3.0 obligations | High (business) | Owner | **Accepted 2026-11-28**: clients and linking server code published under AGPL-3.0; add LICENSE + source-offer in Phase 1 | Phase 1 |
| R-PQ-01 | MLS groups without standard PQ suite | Medium | SEC | Accept until IETF suite available; track | Quarterly |
| R-KT-01 | Key substitution detectable only via safety numbers until key transparency ships | Medium | SEC | Mitigate in Phase 2–3 | Phase 3 |
| R-DEV-01 | Device compromise by spyware | High | SEC | Accept; document; reduce exposure (disappearing msgs, app lock) | Each release |
| R-META-01 | Server-visible metadata (IP at connect, group rosters, timing) | Medium | SEC | Accept with minimisation & retention limits | Each release |
| R-AV-01 | Single-region stage-1 availability, RTO 4 h | Medium | OPS | Accept at 1k users | At 10k users |
| R-BUD-01 | Hetzner CX stock / price changes push cost over budget | Medium | OPS | Mitigate via provider alternatives (INFRASTRUCTURE_COST §2) | Before provisioning |
| R-SC-01 | Dependency/CI compromise | High | OPS | Mitigate (SR-SC01–04) | Phase 1 |
| R-PPL-01 | Small team: separation of duties hard to achieve | Medium | Owner | Mitigate with 2-person rule for deploys/secrets (can be external reviewer) | Phase 1 |
