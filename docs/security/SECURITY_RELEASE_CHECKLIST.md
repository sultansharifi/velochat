# Security Release Gates

No build reaches production unless **every** gate is green with a linked evidence artifact.
"Not tested" is recorded as not tested — never as pass. Absence of findings ≠ absence of vulnerabilities.

| # | Gate | Evidence required | Owner |
|---|---|---|---|
| G1 | No unresolved Critical/High vulnerabilities (SAST, SCA, container, pen test) | Scanner reports + triage log | SEC |
| G2 | Cryptography and key management reviewed by an independent specialist | Signed review report; all High fixed | SEC |
| G3 | Access-control test suite (BOLA/IDOR matrix, role tests) passes | CI run link | BE |
| G4 | No DB, object storage, admin or monitoring port reachable from the Internet | External scan output (dated) | OPS |
| G5 | Dependency, licence and secret scans pass; SBOM published | CI artifacts | OPS |
| G6 | Backup restore tested within RPO/RTO in the last 30 days | Drill record | OPS |
| G7 | Device linking / revocation tests pass, incl. malicious-QR scenario | Test report | CL |
| G8 | Privacy policy and data-retention policy published and match implementation | Docs + purge-job test | PM |
| G9 | Load test at ≥ 3× target concurrency without dropping security controls | Load test report | OPS |
| G10 | Independent security review of sensitive components (auth, crypto core, delivery, media parsing) | Report | SEC |
| G11 | DB-dump / server-compromise exercise recovers no private plaintext | Exercise report | SEC |
| G12 | Release artifacts signed; provenance verifiable; reproducible-build check where feasible | Verification log | OPS |
| G13 | Incident response runbooks and disclosure policy in place | Docs + tabletop record | SEC |
| G14 | Every residual risk has description, severity, owner, and a recorded accept/mitigate decision | RISK_REGISTER entry | PM |

Sign-off: two people, one of whom did not author the release.
