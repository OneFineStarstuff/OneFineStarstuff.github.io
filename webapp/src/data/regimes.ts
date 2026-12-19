export type RegimeKind =
  | 'binding-law'
  | 'supervisory-guidance'
  | 'voluntary-framework'
  | 'technical-standard'
  | 'prudential-standard'
  | 'internal-program'
  | 'fictional';

export type MappingStatus = 'scope-review-required' | 'illustrative-only' | 'simulation-only';

export interface RegimeStatus {
  name: string;
  kind: RegimeKind;
  sourceTitle: string;
  sourceUrls: string[];
  sourceVersion: string;
  provisions: string;
  reviewedAt: string;
  reviewDue: string;
  mappingOwner: string;
  mappingStatus: MappingStatus;
  policyStatus: 'demo-only';
  scopeNote: string;
  mappingRationale: string;
}

const REVIEWED_AT = '2026-12-13';
const REVIEW_DUE = '2027-03-13';
const LEGAL_REVIEW_OWNER = 'Deployment-specific legal/compliance owner (unassigned in this demonstration)';

export const REGIMES: RegimeStatus[] = [
  {
    name: 'EU AI Act (Regulation (EU) 2024/1689, amended by 2026/1744)',
    kind: 'binding-law',
    sourceTitle: 'EUR-Lex Official Journal',
    sourceUrls: ['https://eur-lex.europa.eu/eli/reg/2024/1689/oj', 'https://eur-lex.europa.eu/eli/reg/2026/1744/oj'],
    sourceVersion: 'Regulations (EU) 2024/1689 and 2026/1744; checked 2026-12-13',
    provisions: 'Arts. 6, 11–15, 17, 22, 35, 50, 73, 113; Annexes I, III and IV, as applicable',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'scope-review-required',
    policyStatus: 'demo-only',
    scopeNote: 'Classify the AI system, operator role, intended use, product-law interaction and provision-specific application date. Chapter III, Sections 1–3 apply from 2027-12-02 for Article 6(2)/Annex III systems and 2028-08-02 for Article 6(1)/Annex I systems; other provisions have separate dates.',
    mappingRationale: `Article 11 and Annex IV address high-risk-system technical documentation; Article 12 logging and Article 14 human oversight are specific requirements, not proof that a local control satisfies them. Article 53 obligations concern GPAI model providers. ${LEGAL_REVIEW_OWNER}.`
  },
  {
    name: 'NIST AI RMF 1.0 / Generative AI Profile',
    kind: 'voluntary-framework',
    sourceTitle: 'NIST AI Risk Management Framework',
    sourceUrls: ['https://www.nist.gov/itl/ai-risk-management-framework', 'https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf'],
    sourceVersion: 'NIST AI 100-1 (2023); NIST AI 600-1 (2024)',
    provisions: 'GOVERN, MAP, MEASURE and MANAGE functions; Generative AI Profile',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'illustrative-only',
    policyStatus: 'demo-only',
    scopeNote: 'Voluntary risk-management guidance; not a statute or certification. NIST has described the next AI RMF revision as draft work, not a final replacement.',
    mappingRationale: `A control crosswalk can organize evidence against selected outcomes, but does not establish effectiveness or legal compliance. ${LEGAL_REVIEW_OWNER}.`
  },
  {
    name: 'ISO/IEC 42001:2023 AI management systems',
    kind: 'technical-standard',
    sourceTitle: 'ISO/IEC 42001:2023',
    sourceUrls: ['https://www.iso.org/standard/42001'],
    sourceVersion: 'ISO/IEC 42001:2023',
    provisions: 'AI management-system requirements and guidance for use',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'illustrative-only',
    policyStatus: 'demo-only',
    scopeNote: 'A voluntary standard unless adopted through a contract or other applicable instrument. Certification is not implied by this matrix.',
    mappingRationale: `The organization must define its AIMS boundary, adopted edition and audit scope; a dashboard mapping is not a certification decision. ${LEGAL_REVIEW_OWNER}.`
  },
  {
    name: 'Basel Framework (international prudential standards)',
    kind: 'prudential-standard',
    sourceTitle: 'Basel Committee on Banking Supervision — Basel Framework',
    sourceUrls: ['https://www.bis.org/basel_framework/'],
    sourceVersion: 'Current Basel Framework; national implementation varies',
    provisions: 'Relevant prudential standards selected by the implementing jurisdiction and institution type',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'scope-review-required',
    policyStatus: 'demo-only',
    scopeNote: 'Basel standards are implemented through jurisdictional law and supervisory measures; do not label a generic mapping “Basel III/IV compliant.”',
    mappingRationale: `Map only the locally implemented provisions and the institution's applicable prudential perimeter. ${LEGAL_REVIEW_OWNER}.`
  },
  {
    name: 'SR 11-7 (historical model-risk guidance)',
    kind: 'supervisory-guidance',
    sourceTitle: 'Federal Reserve SR 11-7 (archived)',
    sourceUrls: ['https://www.federalreserve.gov/supervisionreg/srletters/SR1107.htm'],
    sourceVersion: 'Superseded on 2026-04-17 by SR 26-2',
    provisions: 'Historical model-risk guidance; use SR 26-2 for current Federal Reserve guidance',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'illustrative-only',
    policyStatus: 'demo-only',
    scopeNote: 'Retain only for historical lineage; do not present as the current Federal Reserve model-risk letter.',
    mappingRationale: `Map current requirements to SR 26-2 and any applicable OCC/FDIC or state guidance instead. ${LEGAL_REVIEW_OWNER}.`
  },
  {
    name: 'SR 26-2 Revised Guidance on Model Risk Management',
    kind: 'supervisory-guidance',
    sourceTitle: 'Federal Reserve SR 26-2',
    sourceUrls: ['https://www.federalreserve.gov/supervisionreg/srletters/SR2602.htm'],
    sourceVersion: 'Issued 2026-04-17; supersedes SR 11-7 and SR 21-8',
    provisions: 'Revised model-risk management guidance; risk-based approach tailored to model risk profile, size and complexity',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'scope-review-required',
    policyStatus: 'demo-only',
    scopeNote: 'Federal Reserve states this letter is expected to be most relevant to banking organizations over $30 billion in assets that it regulates; determine the entity and supervisory perimeter.',
    mappingRationale: `Evidence may support model-risk governance review but does not replace the institution's model inventory, validation or effective challenge. ${LEGAL_REVIEW_OWNER}.`
  },
  {
    name: 'DORA (Regulation (EU) 2022/2554)',
    kind: 'binding-law',
    sourceTitle: 'EUR-Lex DORA and incident-reporting RTS',
    sourceUrls: ['https://eur-lex.europa.eu/eli/reg/2022/2554/oj', 'https://eur-lex.europa.eu/eli/reg_del/2025/301/oj'],
    sourceVersion: 'Regulation (EU) 2022/2554; Delegated Regulation (EU) 2025/301',
    provisions: 'Arts. 5–16 ICT risk, 17–23 incidents, 24–27 testing, 28–44 third-party risk, 45 information sharing; RTS Article 5 timelines',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'scope-review-required',
    policyStatus: 'demo-only',
    scopeNote: 'Determine financial-entity scope, exclusions, simplified regime, incident classification, authority, weekend/holiday provisions and any notified exceptions.',
    mappingRationale: `A local log or alert hook is not itself DORA reporting or operational-resilience compliance. The RTS gives a four-hour/24-hour initial-report limit, 72-hour intermediate and one-month final timeline subject to conditions and exceptions. ${LEGAL_REVIEW_OWNER}.`
  },
  {
    name: 'NIS2 Directive (EU) 2022/2555',
    kind: 'binding-law',
    sourceTitle: 'EUR-Lex NIS2 Directive',
    sourceUrls: ['https://eur-lex.europa.eu/eli/dir/2022/2555/oj'],
    sourceVersion: 'Directive (EU) 2022/2555; national transposition checked by jurisdiction',
    provisions: 'Arts. 3–4, 20–23 and applicable national transposition measures',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'scope-review-required',
    policyStatus: 'demo-only',
    scopeNote: 'Entity and sector scope, national transposition, competent authority and applicable reporting rules must be determined. DORA is a sector-specific Union act for covered financial entities under NIS2 Article 4.',
    mappingRationale: `Do not infer NIS2 scope or reporting deadlines from a generic post-deploy check. ${LEGAL_REVIEW_OWNER}.`
  },
  {
    name: 'GDPR (Regulation (EU) 2016/679)',
    kind: 'binding-law',
    sourceTitle: 'EUR-Lex General Data Protection Regulation',
    sourceUrls: ['https://eur-lex.europa.eu/eli/reg/2016/679/oj'],
    sourceVersion: 'Regulation (EU) 2016/679; current consolidated text to be checked',
    provisions: 'Arts. 5–6, 9, 13–22, 25, 28, 32–35 and Chapter V, as applicable',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'scope-review-required',
    policyStatus: 'demo-only',
    scopeNote: 'Determine controller/processor roles, territorial scope, purposes, lawful basis, special-category conditions, transfers and national rules.',
    mappingRationale: `Privacy-enhancing technology, redaction or retention settings do not by themselves establish lawfulness or GDPR compliance. ${LEGAL_REVIEW_OWNER}.`
  },
  {
    name: 'ECOA / Regulation B and FCRA',
    kind: 'binding-law',
    sourceTitle: 'CFPB Regulation B and U.S. Code FCRA adverse-action provisions',
    sourceUrls: ['https://www.consumerfinance.gov/rules-policy/regulations/1002/', 'https://uscode.house.gov/view.xhtml?req=granuleid:USC-prelim-title15-section1681m'],
    sourceVersion: 'Current U.S. statutory and regulatory texts; verify amendments and agency guidance',
    provisions: 'ECOA/Regulation B adverse-action reasons; FCRA section 615 where consumer-report rules apply',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'scope-review-required',
    policyStatus: 'demo-only',
    scopeNote: 'Applicability depends on creditor, transaction, decision, consumer-report use and other facts; ECOA and FCRA duties are distinct.',
    mappingRationale: `The 0.800 disparate-impact threshold is not a universal legal safe harbor. Specific, accurate principal reasons and any separate FCRA notices require counsel-reviewed decision logic. ${LEGAL_REVIEW_OWNER}.`
  },
  {
    name: 'MAS FEAT and Singapore AI risk guidance / HKMA GenAI guidance',
    kind: 'supervisory-guidance',
    sourceTitle: 'MAS FEAT / AI Risk Management guidance; HKMA GenAI circular',
    sourceUrls: ['https://www.mas.gov.sg/regulation/guidelines', 'https://www.hkma.gov.hk/eng/news-and-media/circulars/'],
    sourceVersion: 'MAS FEAT principles (2018); MAS AI risk-management guidelines (issued 2026-10-07; phased dates 2027/2028); HKMA GenAI circular (2024-08-19)',
    provisions: 'Instrument-specific principles and supervisory expectations; confirm sections, addressees and effective dates in the official notices',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'scope-review-required',
    policyStatus: 'demo-only',
    scopeNote: 'Separate jurisdictions and instruments; FEAT principles are guidance, and supervisory guidelines/circulars apply according to their own scope and terms.',
    mappingRationale: `Do not combine MAS and HKMA materials into one mandatory rule or claim automated enforcement. ${LEGAL_REVIEW_OWNER}.`
  },
  {
    name: 'FCA Consumer Duty and SMCR',
    kind: 'supervisory-guidance',
    sourceTitle: 'FCA Consumer Duty',
    sourceUrls: ['https://www.fca.org.uk/firms/consumer-duty', 'https://www.fca.org.uk/firms/senior-managers-certification-regime'],
    sourceVersion: 'FCA rules and guidance; applicability depends on regulated activity and firm/role',
    provisions: 'Consumer Duty outcomes and relevant SMCR conduct/accountability requirements',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'scope-review-required',
    policyStatus: 'demo-only',
    scopeNote: 'Assess product/service, customer group, regulated firm, individual function and applicable FCA Handbook provisions.',
    mappingRationale: `A role-to-record mapping is not a conduct-rule assessment, certification or evidence that good consumer outcomes are delivered. ${LEGAL_REVIEW_OWNER}.`
  },
  {
    name: 'HKMA Fintech 2030 AI² (unverified project label)',
    kind: 'internal-program',
    sourceTitle: 'No authoritative instrument verified for this label',
    sourceUrls: [],
    sourceVersion: 'Unverified; do not treat as an HKMA legal or supervisory instrument',
    provisions: 'None established',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'simulation-only',
    policyStatus: 'demo-only',
    scopeNote: 'This name appears in project content, but no authoritative source establishing a “Fintech 2030 AI²” rule was verified.',
    mappingRationale: 'Keep as an internal placeholder only; replace with an exact HKMA instrument and provisions before any external legal mapping.'
  },
  {
    name: 'SEC Rule 17a-4 (broker-dealer records)',
    kind: 'binding-law',
    sourceTitle: 'Electronic Code of Federal Regulations, 17 CFR 240.17a-4',
    sourceUrls: ['https://www.ecfr.gov/current/title-17/chapter-II/part-240/section-240.17a-4'],
    sourceVersion: 'Current eCFR text checked 2026-12-13',
    provisions: 'Record-specific preservation periods; electronic recordkeeping alternatives in paragraph (f)',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'scope-review-required',
    policyStatus: 'demo-only',
    scopeNote: 'Applies to specified broker-dealers and records. Paragraph (f) permits an audit-trail alternative or non-rewriteable, non-erasable format; record types and retention periods differ.',
    mappingRationale: `Object Lock, WORM, hashes or zero-gap metrics alone do not establish Rule 17a-4 compliance; assess accessibility, audit trail, transfer, third-party undertakings and record-specific periods. ${LEGAL_REVIEW_OWNER}.`
  },
  {
    name: 'ANSM medicinal-product advertising (France)',
    kind: 'binding-law',
    sourceTitle: 'French National Agency for Medicines and Health Products Safety (ANSM)',
    sourceUrls: ['https://ansm.sante.fr/'],
    sourceVersion: 'Current French Public Health Code and ANSM procedures must be identified for the product/audience',
    provisions: 'Medicinal-product promotion, audience-specific rules and, where applicable, prior advertising visa (visa PM)',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'scope-review-required',
    policyStatus: 'demo-only',
    scopeNote: 'Confirm product authorisation, target audience, media, applicable Code de la santé publique provisions and current ANSM filing/visa conditions.',
    mappingRationale: `A fictional college vote or OPA rule cannot grant an ANSM visa or regulatory approval. ${LEGAL_REVIEW_OWNER}.`
  },
  {
    name: 'ICGC/GASO (project-defined construct)',
    kind: 'internal-program',
    sourceTitle: 'No public legal source; project-defined simulation construct',
    sourceUrls: [],
    sourceVersion: 'Internal/fictional; no public-law status established',
    provisions: 'None established',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'simulation-only',
    policyStatus: 'demo-only',
    scopeNote: 'Do not classify as a treaty, regulator or binding external obligation without a verifiable instrument.',
    mappingRationale: 'Keep outside statutory compliance counts and label any generated values as demonstration data.'
  },
  {
    name: 'Interstellar AI Governance Accord',
    kind: 'fictional',
    sourceTitle: 'Fictional simulation artifact',
    sourceUrls: [],
    sourceVersion: 'Fictional; no legal source',
    provisions: 'None',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'simulation-only',
    policyStatus: 'demo-only',
    scopeNote: 'Fictional treaty instrument; not law or supervisory guidance.',
    mappingRationale: 'Exclude from real-world legal-compliance calculations and external regulatory filings.'
  },
  {
    name: 'Galactic Treaty Framework',
    kind: 'fictional',
    sourceTitle: 'Fictional simulation artifact',
    sourceUrls: [],
    sourceVersion: 'Fictional; no legal source',
    provisions: 'None',
    reviewedAt: REVIEWED_AT,
    reviewDue: REVIEW_DUE,
    mappingOwner: LEGAL_REVIEW_OWNER,
    mappingStatus: 'simulation-only',
    policyStatus: 'demo-only',
    scopeNote: 'Fictional treaty instrument; not law or supervisory guidance.',
    mappingRationale: 'Exclude from real-world legal-compliance calculations and external regulatory filings.'
  }
];
