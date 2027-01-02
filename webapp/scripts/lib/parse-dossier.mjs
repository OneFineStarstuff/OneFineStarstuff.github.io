export const PROVENANCE_LABEL = 'SIMULATED FIXTURE - NOT LIVE TELEMETRY';

const HASH = '(0x[0-9a-f]{64})(?![0-9a-f])';
const DOSSIER_ID_RE = /GIEN-DOSSIER-\d{4}-\d{3}/;

function signatureSections(md) {
  const parts = md.split(/^## /m);
  const sections = [];
  for (let i = 1; i < parts.length; i += 1) {
    const heading = parts[i].split('\n', 1)[0];
    if (/signature|evidence sealing/i.test(heading)) sections.push(parts[i]);
  }
  return sections.join('\n');
}

function extractSignatures(md) {
  const section = signatureSections(md);
  const out = [];
  for (const algorithm of ['ML-DSA-87', 'Falcon-1024', 'SLH-DSA']) {
    const re = new RegExp(algorithm + '[^\\n]*?' + HASH);
    const m = re.exec(section);
    if (m) out.push({ algorithm, value: m[1] });
  }
  return out;
}

function extractMerkleRoot(md) {
  const patterns = [
    new RegExp('Merkle root \\(sealed\\):\\s*' + HASH, 'i'),
    new RegExp('frozen merkle root[^\\n]*?' + HASH, 'i'),
    new RegExp('Window Merkle root:\\s*' + HASH, 'i'),
    new RegExp('sealed merkle root[^\\n]*?' + HASH, 'i'),
  ];
  for (const re of patterns) {
    const m = re.exec(md);
    if (m) return m[1];
  }
  return null;
}

function extractWindow(md) {
  const m = /Evaluation window:\*{0,2}\s*([^\n]+)/.exec(md);
  if (!m) return null;
  const cleaned = m[1].split(/\.\s|\s*\|/)[0].replace(/\*+$/, '').trim();
  return cleaned || null;
}

function extractChecklist(md) {
  const items = [];
  const re = /^- \[[xX ]\]\s+(.+)$/gm;
  let m;
  while ((m = re.exec(md)) !== null) items.push(m[1].trim());
  return items;
}

function buildHeadlines(items) {
  const gSri = items.find((t) => /^G-SRI\s+[\d.]+/.test(t));
  const sSys = items.find((t) => /^S_sys\s+[\d.]+/.test(t));
  const tee = items.find((t) => /TEE\s+\d+\/\d+/.test(t));
  const zkml = items.find((t) => /zkML\s+[\d.]+%/.test(t));
  const systemicRisk = gSri
    ? {
        label: 'G-SRI ' + /^G-SRI\s+([\d.]+)/.exec(gSri)[1],
        detail: [gSri, sSys].filter(Boolean).join(' '),
      }
    : null;
  const attestation = tee
    ? { label: 'TEE ' + /TEE\s+(\d+\/\d+)/.exec(tee)[1], detail: tee }
    : null;
  const zkmlHeadline = zkml
    ? { label: /zkML\s+([\d.]+%)/.exec(zkml)[1], detail: zkml }
    : null;
  return { systemicRisk, attestation, zkml: zkmlHeadline };
}

function extractContinuity(items) {
  const item = items.find((t) => /CP GREEN \(/.test(t));
  if (!item) return null;
  const m = /CP GREEN \([^)]+\)/.exec(item);
  return m ? m[0] : null;
}

function extractAlert(items) {
  const item = items.find((t) => /alert\s+(GREEN|AMBER|RED)/i.test(t));
  if (!item) return null;
  const m = /alert\s+(GREEN|AMBER|RED)\s*(EL-\d)?/i.exec(item);
  if (!m) return null;
  return m[1].toUpperCase() + (m[2] ? ' (' + m[2] + ')' : '');
}

function extractArtefacts(md) {
  const m = /([\d,]+)\s*artefacts sealed/i.exec(md) || /artefacts sealed[^\n]*?([\d,]+)/i.exec(md);
  return m ? Number(m[1].replace(/,/g, '')) : null;
}

export function parseDossier(md, source) {
  const errors = [];
  const warnings = [];
  const idMatch = DOSSIER_ID_RE.exec(md);
  const dossierId = idMatch ? idMatch[0] : null;
  const window = extractWindow(md);
  const merkleRoot = extractMerkleRoot(md);
  const signatures = extractSignatures(md);
  const checklist = extractChecklist(md);
  const headlines = buildHeadlines(checklist);
  const continuityProtocols = extractContinuity(checklist);
  const alertLevel = extractAlert(checklist);
  const artefacts = extractArtefacts(md);

  if (!dossierId) errors.push('dossierId (GIEN-DOSSIER-YYYY-DDD) not found');
  if (!window) errors.push('evaluation window not found');
  if (!merkleRoot) errors.push('frozen/sealed Merkle root (0x + 64 hex) not found');
  if (signatures.length === 0) errors.push('no PQC signature blocks found');
  if (!headlines.systemicRisk) errors.push('G-SRI checklist headline not found');
  if (!headlines.attestation) errors.push('TEE attestation checklist headline not found');
  if (!headlines.zkml) errors.push('zkML checklist headline not found');
  if (!continuityProtocols) errors.push('continuity (CP GREEN) checklist item not found');
  if (!alertLevel) errors.push('alert level checklist item not found');
  if (checklist.length === 0) warnings.push('no dashboard checklist items found');
  if (artefacts === null) warnings.push('artefact count not found');

  return {
    ok: errors.length === 0,
    errors,
    warnings,
    dossier: {
      dossierId,
      source,
      window,
      merkleRoot,
      artefacts,
      signatures,
      checklist,
      headlines,
      continuityProtocols,
      alertLevel,
      provenanceLabel: PROVENANCE_LABEL,
    },
  };
}

export function dossierSortKey(dossierId) {
  const m = /GIEN-DOSSIER-(\d{4})-(\d{3})/.exec(dossierId || '');
  return m ? m[1] + '-' + m[2] : '0000-000';
}
