#!/usr/bin/env node
// B7 (WP-114): validate compliance/crosswalk.yaml against the repository's JSON Schema 2020-12.
import { readFileSync } from 'node:fs';
import YAML from 'yaml';
import Ajv2020 from 'ajv/dist/2020.js';

try {
  const document = YAML.parse(readFileSync('compliance/crosswalk.yaml', 'utf8'));
  const schema = JSON.parse(readFileSync('schemas/crosswalk.schema.json', 'utf8'));
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);

  if (!validate(document)) {
    console.error('CROSSWALK INVALID:', JSON.stringify(validate.errors, null, 2));
    process.exitCode = 1;
  } else {
    console.log(
      'CROSSWALK VALID (' +
      document.regimes.length +
      ' regimes, catalog rev ' +
      document.catalog_rev +
      ')',
    );
  }
} catch (error) {
  console.error('CROSSWALK VALIDATION ERROR:', error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
}
