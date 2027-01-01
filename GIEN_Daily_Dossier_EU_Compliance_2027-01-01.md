# GIEN / Sentinel Daily EU Regulatory Compliance and Systemic-Risk Dossier

**Dossier:** GIEN-EU-2027-001
**Evaluation window:** 2026-12-31 09:00 UTC -> 2027-01-01 09:00 UTC
**Status:** FICTIONAL GOVERNANCE SIMULATION; NOT LEGAL ADVICE OR CONFORMITY ASSESSMENT

## Executive result

The current main branch is a static GIEN/Sentinel assurance demonstration, not a production
PQC, RSI, or live-system registry. The latest sealed repository fixture is
`GIEN-DOSSIER-2026-365`; the webapp has been updated to render it instead of dossier 364.
This dossier therefore reports repository and deployment evidence, with simulated risk values
clearly separated from live telemetry. No claim of real regulatory conformity or real cryptographic
evidence is made.

## Evidence window and availability

| Source | Result |
|---|---|
| Repository commits | 3 commits in the past 24-hour window, all on 2026-12-31 |
| GitHub Actions | Workflow catalog is available; live run evidence could not be retrieved by the active integration in this session |
| GitHub Pages | Public DNS/network validation was unavailable in this session |
| OSCAL differential test | 7/7 checks passed; no control-dictionary test failure |
| RSI unit tests | Evidence-registry and experiment-plan tests passed before the missing-PyYAML dependency was isolated |
| Webapp build | TSC initially found one stale evidence ID in the dossier 365 fixture; that ID was corrected |

## Official EU legal basis

The following are authoritative primary-text pointers. Official portal text, applicability dates,
delegated acts, and implementing acts must be rechecked before a filing.

| Instrument | Official EUR-Lex source | Appraisal in this application |
|---|---|---|
| Regulation (EU) 2024/1689, AI Act | https://eur-lex.europa.eu/eli/reg/2024/1689/oj | Risk-management, technical documentation, logging, human oversight, accuracy, robustness, cybersecurity, and post-market monitoring evidence |
| Regulation (EU) 2022/2554, DORA | https://eur-lex.europa.eu/eli/reg/2022/2554/oj | ICT risk, incident reporting, resilience testing, third-party ICT risk, and audit evidence |
| Directive (EU) 2022/2555, NIS2 | https://eur-lex.europa.eu/eli/dir/2022/2555/oj | Risk, incident, supply-chain, vulnerability and reporting controls for in-scope entities |
| Regulation (EU) 2024/2847, Cyber Resilience Act | https://eur-lex.europa.eu/eli/reg/2024/2847/oj | Secure-by-design lifecycle, vulnerability handling, SBOM/CBOM, incident reporting and lifecycle support |
| Regulation (EU) 2016/679, GDPR | https://eur-lex.europa.eu/eli/reg/2016/679/oj | Privacy, purpose limitation, data minimisation, access, retention and security of personal data |
| Regulation (EU) 2024/1183, European Digital Identity Framework | https://eur-lex.europa.eu/eli/reg/2024/1183/oj | Wallet, trust-service and cryptographic transition dependencies; no assertion that the app is a notified wallet or qualified trust service |

Official implementation context:

- European Commission Digital Strategy: https://digital-strategy.ec.europa.eu/en/policies/quantum-technologies
- ENISA: https://www.enisa.europa.eu/topics/cryptography
- ENISA PQC resources: https://www.enisa.europa.eu/publications/post-quantum-cryptography-current-state-and-quantum-mitigation
- NIST PQC standards: https://csrc.nist.gov/projects/post-quantum-cryptography

## Simulated systemic-risk assessment

| Index | Simulated value | Interpretation | Evidence status |
|---|---:|---|---|
| G-SRI | 21.6 (-0.1) | Comfort band | Fixture only |
| S_sys | 0.133 (-0.001) | Below 0.200 comfort threshold | Fixture only |
| C-SRI | 12.0 (-0.1) | Compliance-side risk | Fixture only |
| CCR-I | 13.6 (-0.1) | Cryptographic readiness | Fixture only |
| p(doom) | 0.05% | Held at kernel floor | Not a real probability |
| Delta_OSCAL | 0 controls | No catalog-dictionary drift in test fixture | Test-based estimate |

These values must not be reported to regulators as telemetry. They are a static demonstration
and must carry the repository's `SIMULATED DATA - NOT EVIDENCE` watermark.

## Cryptographic control assessment

### PQC posture

- Repository specifications cover ML-DSA-87, Falcon-1024, SLH-DSA-SHA2-256s and SHA-384 sealing.
- Production use is explicitly not demonstrated: the repository logger uses demo HMAC-SHA512,
  local JSON and placeholder signatures.
- Required production state: HSM-backed dual control, FIPS-validated modules, approved crypto agility,
  true Merkle-DAG roots, WORM compliance mode, inter-jurisdictional replication and independent verification.
- Required migration sequence: inventory, algorithm and dependency assessment, hybrid transition,
  crypto-agility implementation, HSM/KMS integration, certificate-chain testing, signing re-anchoring,
  and incident-recovery drills.

### RSI assurance posture

- Claim classes A1/A2/A3, E0-E4 readiness levels and claim-lapse rules exist in the repository.
- A3 independent assurance is required for E2-E4 and a human authority is required for promotion.
- The evidence registry rejects broken links, payload tampering and duplicate records.
- Missing implementation controls remain: independent operator custody, real external assurance,
  operational evidence signing, production WORM, revocation and claim-expiry automation.

## OSCAL diff and required fixes

1. Upgrade the webapp from dossier 364 to dossier 365.
2. Update evidence exports and export filenames to dossier 365.
3. Keep every index and export visibly labelled as simulated.
4. Use a versioned `PQC/RSI` data source rather than hard-coded page values.
5. Add an evidence freshness timestamp and source provenance to each dashboard card.
6. Add automated lockfile materialisation and dependency review for the webapp.
7. Run `npm ci` in CI rather than `npm install` where a package lock is maintained.
8. Add a CI gate that fails when live-telemetry mode is active but required inputs are stale or absent.

## Rollout plan

| Phase | Window | Required outcome |
|---|---|---|
| 0. Contain | 0-30 days | Freeze publication, label all exports, inventory TLS, tokens, signing and certificate dependencies |
| 1. Evidence | 30-60 days | Implement provenance, freshness, claim expiry, independent review and reproducible builds |
| 2. Hybrid crypto | 60-180 days | Deploy hybrid signatures/KEM where approved, HSM custody and crypto-agile key identifiers |
| 3. PQC pilots | 180-365 days | Pilot ML-DSA-87 and SLH-DSA root sealing; test Falcon only where standard and module status is final |
| 4. Assurance | 365-730 days | Independent A3 engagements, production WORM, disaster recovery and annual re-evaluation |

## Probing questions

- Can any displayed GREEN band be traced to a live, signed, time-bounded artifact?
- Which claims remain A1 self-attestation rather than A2 test evidence or A3 independent assurance?
- Does the export preserve the claim scope and known limitations, or can it be mistaken for a seal?
- What happens when a WORM anchor, signature key or attestation quote expires?
- Who can author and who can approve an independent assurance report?
- Are revoked, superseded and withdrawn claims removed from active presentation?
- Can the app survive an unavailable policy service or stale OSCAL catalog?
- How are model, harness, evaluator, seed, dependency and environment digests captured?
- What is the cryptographic migration path for old evidence, signatures and certificates?
- Which user actions expose sensitive details or make high-consequence states ambiguous?
- Do mobile layouts preserve the warning, band, freshness and evidence provenance?
- Where do users see the difference between simulation, draft, pilot and production claims?
