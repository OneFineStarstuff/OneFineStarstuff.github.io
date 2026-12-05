#!/usr/bin/env node
// B7 (WP-114): validate crosswalk YAML against its Draft 2020-12 JSON Schema.
// Exit codes: 0 valid; 1 schema violation; 2 missing or invalid input/dependency.
import { readFileSync } from 'node:fs';
import YAML from 'yaml';
import Ajv2020 from 'ajv/dist/2020.js';

const crosswalkPath = 'compliance/crosswalk.yaml';
const schemaPath = 'schemas/crosswalk.schema.json';

let document;
let schema;
try {
  document = YAML.parse(readFileSync(crosswalkPath, 'utf8'));
  schema = JSON.parse(readFileSync(schemaPath, 'utf8'));
} catch (error) {
  console.error(
    'CROSSWALK INPUT ERROR:',
    error instanceof Error ? error.message : String(error),
  );
  process.exit(2);
}

try {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  if (!validate(document)) {
    console.error('CROSSWALK INVALID:', JSON.stringify(validate.errors, null, 2));
    process.exit(1);
  }
  console.log(
    `CROSSWALK VALID (${document.regimes.length} regimes, catalog rev ${document.catalog_rev})`,
  );
} catch (error) {
  console.error(
    'CROSSWALK VALIDATOR ERROR:',
    error instanceof Error ? error.message : String(error),
  );
  process.exit(2);
}
