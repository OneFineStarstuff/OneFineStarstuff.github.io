import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createInternalSimulationReportMetadata,
  escapeHtml,
} from '../src/lib/internalReport.mjs';

const generatedAt = '2026-12-23T00:00:00.000Z';

test('creates internal-only metadata and does not invent an observation window', () => {
  const metadata = createInternalSimulationReportMetadata({ generatedAt });
  assert.equal(metadata.artifactType, 'GIEN_INTERNAL_SIMULATION_REPORT');
  assert.equal(metadata.audienceScope, 'INTERNAL_ONLY');
  assert.equal(metadata.dataStatus, 'SIMULATED');
  assert.equal(metadata.generatedAt, generatedAt);
  assert.equal(metadata.reportingWindow, null);
  assert.deepEqual(metadata.sourceIds, ['bundled-fixture-corpus']);
  assert.equal(metadata.presentationLayer, 'executive');
  assert.match(metadata.presentationLayerSemantics, /does not filter or redact/i);
  assert.match(metadata.classificationSemantics, /does not enforce authorization/i);
  assert.match(metadata.disclaimer, /not .* regulatory submission/i);
  assert.ok(Object.isFrozen(metadata));
  assert.ok(Object.isFrozen(metadata.sourceIds));
});

test('allows only internal review profiles, supported layers, and document labels', () => {
  assert.equal(
    createInternalSimulationReportMetadata({
      generatedAt,
      audienceProfile: 'engineer',
      presentationLayer: 'crypto',
      classificationLabel: 'SYNTHETIC-ONLY',
    }).audienceProfile,
    'engineer',
  );
  assert.throws(
    () => createInternalSimulationReportMetadata({ generatedAt, audienceProfile: 'regulator' }),
    /internal review profile/,
  );
  assert.throws(
    () => createInternalSimulationReportMetadata({ generatedAt, presentationLayer: 'redacted' }),
    /supported descriptive layer/,
  );
  assert.throws(
    () => createInternalSimulationReportMetadata({ generatedAt, classificationLabel: 'CONFIDENTIAL' }),
    /internal display label/,
  );
});

test('rejects malformed timestamps and empty source identifiers', () => {
  assert.throws(
    () => createInternalSimulationReportMetadata({ generatedAt: 'not-a-date' }),
    /valid ISO-8601 UTC timestamp/,
  );
  assert.throws(
    () => createInternalSimulationReportMetadata({ generatedAt, sourceId: '   ' }),
    /non-empty string/,
  );
});

test('escapes HTML metacharacters before report text is written into a document', () => {
  assert.equal(
    escapeHtml(`<script title="x">'A & B'</script>`),
    '&lt;script title=&quot;x&quot;&gt;&#39;A &amp; B&#39;&lt;/script&gt;',
  );
});
