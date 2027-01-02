// GENERATED FILE - DO NOT EDIT. Regenerate with: npm run generate:data
export interface GeneratedDossier {
  dossierId: string;
  source: string;
  window: string;
  merkleRoot: string;
  artefacts: number | null;
  signatures: { algorithm: string; value: string }[];
  checklist: string[];
  headlines: {
    systemicRisk: { label: string; detail: string };
    attestation: { label: string; detail: string };
    zkml: { label: string; detail: string };
  };
  continuityProtocols: string;
  alertLevel: string;
  provenanceLabel: string;
}
export const latestDossier: GeneratedDossier = {
  "dossierId": "GIEN-DOSSIER-2027-002",
  "source": "GIEN_Daily_Dossier_2027-01-02.md",
  "window": "2027-01-01 09:00 UTC → 2027-01-02 09:00 UTC",
  "merkleRoot": "0x4b633aff56eba293107074efe17a297d407139c3d6ed1b5afb65599a3752791a",
  "artefacts": 26,
  "signatures": [
    {
      "algorithm": "ML-DSA-87",
      "value": "0xa3a15d50af429ce307acf20a4046f60de5aa01965d4dbb1b2f9a8c25d428fb1c"
    },
    {
      "algorithm": "Falcon-1024",
      "value": "0x0f49d860211cdec7e1ec3fe6b93062462e72f05fbb3861a8e6fa2dba2832dcfd"
    },
    {
      "algorithm": "SLH-DSA",
      "value": "0x6cf06380a3f610abbc2c6cd2211ade7e784ae01719320825ae6bdf4f8d4cbcde"
    }
  ],
  "checklist": [
    "G-SRI 21.4 (−0.1, new epoch low, 78th improving of last 79)",
    "S_sys 0.131 (−0.1, new epoch low)",
    "p(doom) 0.05% HELD at kernel floor; p(doom)_kernel 0.05% steady",
    "Δ_drift 0.0σ centered (65th inside ±0.1σ); Δ_OSCAL 0 (rev 1165)",
    "zkML 99.5% held, p99 3.4 s, DI 0.955 (80th compliant)",
    "TEE 52/52 at 99.7%; ZTAI-02 79th closed window at 100%",
    "Domains GREEN (80th); CP GREEN (79th); alert GREEN EL-1",
    "Panels 13–15 1,597 checks 100% bit-identical REPLAY-RB-2027-002",
    "TLA+ rev 1224 (94/94); GitOps 219/219; Transcript Registry 499 held",
    "PQC WORM: FIPS 203/204/205, zero ledger gaps, frozen Merkle root"
  ],
  "headlines": {
    "systemicRisk": {
      "label": "G-SRI 21.4",
      "detail": "G-SRI 21.4 (−0.1, new epoch low, 78th improving of last 79) S_sys 0.131 (−0.1, new epoch low)"
    },
    "attestation": {
      "label": "TEE 52/52",
      "detail": "TEE 52/52 at 99.7%; ZTAI-02 79th closed window at 100%"
    },
    "zkml": {
      "label": "99.5%",
      "detail": "zkML 99.5% held, p99 3.4 s, DI 0.955 (80th compliant)"
    }
  },
  "continuityProtocols": "CP GREEN (79th)",
  "alertLevel": "GREEN (EL-1)",
  "provenanceLabel": "SIMULATED FIXTURE - NOT LIVE TELEMETRY"
};
