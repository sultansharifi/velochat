# Security Test Results

Only tests that were actually executed are listed. Environment: cloud Linux container, Node 20/npm, PostgreSQL 16.15, 2026-11-28.

## Phase 0 — tests run against the **current** Velochat code (commit `80fcecb`)

| Test | Command / harness | Result |
|---|---|---|
| Install | `npm ci` | Pass |
| Lint | `npm run lint` | Pass (0 errors, quiet mode) |
| Type check | `npm run typecheck` | Pass |
| Build | `npm run build` | Pass (warning: chunk > 500 kB) |
| Dependency audit (prod) | `npm audit --omit=dev` | **Fail: 8 advisories (4 high, 4 moderate)** — moment, nanoid, postcss, postcss-selector-parser, react-router, react-router-dom, source-map-js, zod |
| RLS authorisation harness | `PGURL=… BASELINE_ONLY=1 security/rls-audit/run.sh` (real migration on PostgreSQL 16 + Supabase auth/storage stub + synthetic users) | **12 attack cases succeeded (C01–C12; C10–C12 added in Phase 0.5), 4 control cases held (N01–N04), plaintext confirmed in DB (I01).** Raw output: `security/rls-audit/RESULTS-2026-11-28-baseline.txt` |
| Smoke test against Supabase | `npm run test:smoke` | **Not run** — needs a Supabase instance (Docker stack not started) |

### Harness limitations
* Supabase `auth.*` and `storage.*` are minimal stand-ins (`00_supabase_stub.sql`), not the real services. Case C09 (anonymous object listing) depends on Supabase Storage API behaviour and should be re-confirmed on a real Supabase project.
* Realtime, PostgREST column exposure and GoTrue behaviour were not exercised.

## Phase 0.5 — legacy hotfixes
See [PHASE_0_5_HOTFIXES.md](PHASE_0_5_HOTFIXES.md#tests-actually-run). Summary: 11 of 12 attack cases are now blocked, C07 remains open, and P01–P09 pass. lint, typecheck and build pass. Nothing was tested against real Supabase.

## v2 (rebuild)
No code exists yet; **no v2 tests have been run.**
