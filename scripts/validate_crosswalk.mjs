#!/usr/bin/env node
// B7 (WP-114): validate compliance/crosswalk.yaml against the Draft 2020-12 schema.
// Exit codes: 0 valid; 1 schema or document violation; 2 missing dependencies/files.
import { readFileSync } from 'node:fs';
import YAML from 'yaml';
import Ajv2020 from 'ajv/dist/2020.js';

const crosswalkPath = 'compliance/crosswalk.yaml';
const schemaPath = 'schemas/crosswalk.schema.json';

let doc;
let schema;
try {
  doc = YAML.parse(readFileSync(crosswalkPath, 'utf8'));
  schema = JSON.parse(readFileSync(schemaPath, 'utf8'));
} catch (error) {
  console.error('CROSSWALK INPUT ERROR:', error instanceof Error ? error.message : String(error));
  process.exit(2);
}

const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
if (!validate(doc)) {
  console.error('CROSSWALK INVALID:', JSON.stringify(validate.errors, null, 2));
  process.exit(1);
}

console.log(
  'CROSSWALK VALID (' +
    doc.regimes.length +
    ' regimes, catalog rev ' +
    doc.catalog_rev +
    ')'
);
