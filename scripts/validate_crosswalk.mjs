#!/usr/bin/env node
// B7 (WP-114): validate compliance/crosswalk.yaml against schemas/crosswalk.schema.json.
// The schema declares JSON Schema draft 2020-12. Default Ajv does not load that dialect.
// Install once: npm i -D yaml ajv
// Exit codes: 0 valid; 1 schema violation; 2 missing deps.
import { readFileSync } from 'node:fs';
import process from 'node:process';
import YAML from 'yaml';
import Ajv2020 from 'ajv/dist/2020.js';

const doc = YAML.parse(readFileSync('compliance/crosswalk.yaml', 'utf-8'));
const schema = JSON.parse(readFileSync('schemas/crosswalk.schema.json', 'utf-8'));
const validate = new Ajv2020({ allErrors: true, strict: false }).compile(schema);
if (!validate(doc)) {
  process.stderr.write(`CROSSWALK INVALID: ${JSON.stringify(validate.errors, null, 2)}\n`);
  process.exit(1);
}
process.stdout.write(`CROSSWALK VALID (${doc.regimes.length} regimes, catalog rev ${doc.catalog_rev})\n`);
