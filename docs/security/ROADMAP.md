# Development Roadmap

A phase is "complete" only when every exit criterion is met **with evidence** recorded in
`SECURITY_TEST_RESULTS.md`. Durations are estimates for 2 senior engineers.

| Phase | Scope | Exit criteria (all required) | Est. |
|---|---|---|---|
| **0 — Research & architecture** (this PR) | Audit of current app, threat model, crypto selection, architecture, data flows, incident matrix, requirements, infra & cost, gates | Docs merged; owner decision on libsignal licence (CRYPTOGRAPHY_DESIGN §5); owner acceptance of top residual risks list | done pending review |
| **0.5 — Legacy hotfixes** (recommended, parallel) | Rotate TURN creds; fix RLS findings F-02–F-10; private bucket; `npm audit fix` | RLS harness cases C01–C09 all **blocked**; credentials rotated | 1 week |
| **1 — Secure foundation** | Repo skeleton (Rust workspace, Flutter app), IaC, hardened hosts, PostgreSQL roles, secrets (SOPS), passkey auth, device registration & linking, token model, API framework with authz/limits, CI (SAST, `cargo-deny`, gitleaks, SBOM, signed builds), `SECURITY.md` | Authz matrix tests pass; external port scan shows only intended ports; token replay test passes; restore drill done; no High findings in scanners | 3–4 months |
| **1-spike** (first 3 weeks of Phase 1) | Prove libsignal + OpenMLS compile and interoperate in the Rust core on Android, iOS, desktop via flutter_rust_bridge | Round-trip encrypted messages on real devices; binary size and performance recorded; licences confirmed | 3 weeks |
| **2 — Private messaging** | 1:1 libsignal, groups MLS, safety numbers, key-change UX, encrypted attachments, push without content, local encrypted DB | DB-dump exercise recovers zero plaintext; malicious-server key-swap detected; removed member can't decrypt next epoch; test vectors pass | 4–5 months |
| **3 — Privacy & account protection** | Username discovery, optional phone with rate-limited discovery, anti-scraping, message requests, encrypted backups, disappearing messages, data export/deletion | Enumeration test under limits; backup unreadable without recovery key; deletion verified incl. backups expiry | 2–3 months |
| **4 — Advanced communication** | 1:1 and group calls with E2EE frames, relay-only mode, voice rooms, screen share, public channels & communities with moderation | SFU capture shows only E2EE frames; non-participant cannot join; channels clearly labelled non-E2EE | 3–4 months |
| **5 — Security validation** | Fuzzing, load test at 3× stage target, independent crypto review, pen test, fixes, restore drill | Release gates in SECURITY_RELEASE_CHECKLIST all green | 1–2 months |
| **6 — Controlled launch** | Invite-only beta, monitoring, disclosure program, gradual capacity growth | 30 days with no unresolved High; incident runbooks exercised | ongoing |

Web client: after Phase 5, separate threat model, labelled reduced-assurance until independently reviewed.
