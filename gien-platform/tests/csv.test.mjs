import test from 'node:test';
import assert from 'node:assert/strict';
import { toCsv } from '../src/lib/csv.mjs';

test('serializes RFC 4180 quoted fields and doubles embedded quotes', () => {
  const csv = toCsv([
    { name: 'North, East', note: 'A "quoted" value', count: 2 },
  ]);

  assert.equal(
    csv,
    '"name","note","count"\r\n"North, East","A ""quoted"" value","2"',
  );
});

test('preserves embedded CRLF inside quoted fields and uses CRLF between records', () => {
  const csv = toCsv([
    { note: 'first line\r\nsecond line' },
    { note: 'third line' },
  ]);

  assert.equal(csv, '"note"\r\n"first line\r\nsecond line"\r\n"third line"');
});

test('neutralizes spreadsheet formula prefixes in string cells', () => {
  const csv = toCsv([
    { value: '=1+1' },
    { value: '  +SUM(1,2)' },
    { value: '\t@SUM(1,2)' },
    { value: '＝1+1' },
    { value: '－1+2' },
  ]);

  assert.equal(
    csv,
    '"value"\r\n"\'=1+1"\r\n"\'  +SUM(1,2)"\r\n"\'\t@SUM(1,2)"\r\n"\'＝1+1"\r\n"\'－1+2"',
  );
});

test('does not rewrite typed numeric or boolean values', () => {
  assert.equal(
    toCsv([{ negative: -42, positive: 3.5, enabled: true }]),
    '"negative","positive","enabled"\r\n"-42","3.5","true"',
  );
});

test('returns an empty string for an empty row set', () => {
  assert.equal(toCsv([]), '');
});

test('quotes and neutralizes user-controlled header labels', () => {
  assert.equal(toCsv([{ '=formula,header': 'safe' }]), '"\'=formula,header"\r\n"safe"');
});
