# Security architecture — Phase 0 deliverables

Phase 0 of rebuilding Velochat as a privacy-first, end-to-end-encrypted messenger.
**Nothing below is implemented yet.** These documents define what will be built and how it will be verified.

| # | Deliverable (master prompt §41) | Document |
|---|---|---|
| — | Audit of the existing app | [00_CURRENT_STATE_AUDIT.md](00_CURRENT_STATE_AUDIT.md) |
| 1 | Master system architecture | [SYSTEM_ARCHITECTURE.md](SYSTEM_ARCHITECTURE.md) |
| 2 | Security architecture diagram | [SECURITY_ARCHITECTURE.md](SECURITY_ARCHITECTURE.md) |
| 3 | Threat model (STRIDE/LINDDUN/OWASP) | [THREAT_MODEL.md](THREAT_MODEL.md) |
| 4 | Technology stack evaluation | [TECH_STACK_EVALUATION.md](TECH_STACK_EVALUATION.md) |
| 5 | Cryptographic protocol selection | [CRYPTOGRAPHY_DESIGN.md](CRYPTOGRAPHY_DESIGN.md) |
| 6 | Database and data-flow design | [DATA_FLOW_AND_DATABASE.md](DATA_FLOW_AND_DATABASE.md) |
| 7 | Historical vulnerability mitigation matrix | [HISTORICAL_INCIDENT_MATRIX.md](HISTORICAL_INCIDENT_MATRIX.md) |
| 8 | Security requirements matrix | [SECURITY_REQUIREMENTS.md](SECURITY_REQUIREMENTS.md) |
| 9 | Infrastructure for 1,000 users | [INFRASTRUCTURE_1000_USERS.md](INFRASTRUCTURE_1000_USERS.md) |
| 10 | Monthly infrastructure cost | [INFRASTRUCTURE_COST.md](INFRASTRUCTURE_COST.md) |
| 11 | Development roadmap | [ROADMAP.md](ROADMAP.md) |
| 12 | Security release gates | [SECURITY_RELEASE_CHECKLIST.md](SECURITY_RELEASE_CHECKLIST.md) |
| — | Architecture decision records | [adr/](adr/) |
| — | Phase 0.5 hotfixes for the current app | [PHASE_0_5_HOTFIXES.md](PHASE_0_5_HOTFIXES.md) |
| — | Tests actually run | [SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md) |
| — | IP address metadata | [IP_METADATA.md](IP_METADATA.md) |
| — | Push setup (owner, manual) | [PUSH_SETUP.md](PUSH_SETUP.md) |
| — | Risk register | [RISK_REGISTER.md](RISK_REGISTER.md) |

Documents from master prompt §37 not yet written (scheduled for Phase 1 because they depend on code):
KEY_MANAGEMENT.md (lifecycle partly in CRYPTOGRAPHY_DESIGN), API_SPECIFICATION.md, PRIVACY_POLICY.md,
DATA_RETENTION_POLICY.md, ACCESS_CONTROL_MATRIX.md, THIRD_PARTY_RISK_REGISTER.md, SECURITY_TEST_PLAN.md,
INCIDENT_RESPONSE.md, DISASTER_RECOVERY.md, DEPLOYMENT_GUIDE.md, SBOM.
