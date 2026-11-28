# Security Policy

## Current status — read this first

* The **live Velochat app** (React + Supabase, `src/`) is **not end-to-end encrypted**.
  Messages, media and call metadata can be read by whoever operates the server.
  Phase 0.5 hardened its access rules (see `docs/security/PHASE_0_5_HOTFIXES.md`),
  but it is a prototype. Do not use it for anything sensitive.
* **Velochat v2** (`v2/`) is being rebuilt to the design in `docs/security/`.
  It contains no messaging, authentication or cryptography yet and must not be
  described as secure or E2EE until the release gates in
  `docs/security/SECURITY_RELEASE_CHECKLIST.md` pass with recorded evidence.

## Reporting a vulnerability

Please report privately through GitHub: **Security → Report a vulnerability** on this
repository (private vulnerability reporting). Do not open a public issue for a
security problem, and do not include other people's data in a report.

Include what you found, how to reproduce it, and the impact you expect. We aim to:

| Step | Target |
|---|---|
| Acknowledge the report | 3 working days |
| Initial assessment and severity | 10 working days |
| Fix or mitigation for High/Critical | 30 days, or sooner if actively exploited |
| Public advisory | after a fix ships, crediting you unless you prefer otherwise |

## Scope

In scope: code in this repository, the Supabase policies in `supabase/migrations/`,
and the v2 server and database schema. Out of scope: denial of service by volume,
social engineering, physical attacks, and third-party services (Supabase, GitHub,
TURN providers) except where our configuration of them is at fault.

## Safe harbour

Good-faith research that respects this policy, avoids privacy violations and service
disruption, and uses only accounts you own or have permission to test, will not be
pursued by the project.

## Licence

v2 is licensed under AGPL-3.0-only (`v2/LICENSE`), as decided in
`docs/security/adr/ADR-003`.
