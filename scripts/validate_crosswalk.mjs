#!/usr/bin/env node
// B7 (WP-114): validate compliance/crosswalk.yaml against schemas/crosswalk.schema.json.
// The schema declares JSON Schema Draft 2020-12; use Ajv's matching implementation.
// Exit codes: 0 valid; 1 schema violation; 2 missing deps.
import { readFileSync } from 'node:fs';
import process from 'node:process';
import YAML from 'yaml';
import Ajv2020 from 'ajv/dist/2020.js';

const doc = YAML.parse(readFileSync('compliance/crosswalk.yaml', 'utf-8'));
const schema = JSON.parse(readFileSync('schemas/crosswalk.schema.json', 'utf-8'));
const validate = new Ajv2020({ allErrors: true }).compile(schema);
if (!validate(doc)) {
  console.error('CROSSWALK INVALID:', JSON.stringify(validate.errors, null, 2));
  process.exit(1);
}
console.log('CROSSWALK VALID (' + doc.regimes.length + ' regimes, catalog rev ' + doc.catalog_rev + ')');
