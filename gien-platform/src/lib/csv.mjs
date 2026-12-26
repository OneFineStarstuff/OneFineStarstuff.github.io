const FORMULA_PREFIX = /^[\u0000-\u0020]*[=+\-@＝＋－＠]/u;
const CONTROL_PREFIX = /^[\t\r\n]/u;

function safeCellText(value) {
  const text = value == null ? '' : String(value);

  if (
    typeof value === 'string' &&
    (FORMULA_PREFIX.test(text) || CONTROL_PREFIX.test(text))
  ) {
    return `'${text}`;
  }

  return text;
}

function quoteField(value) {
  const text = safeCellText(value);
  return `"${text.replace(/"/g, '""')}"`;
}

/**
 * Serialize object rows as RFC 4180 CSV.
 *
 * All cells are quoted, embedded quotes are doubled, and records use CRLF.
 * String cells that could be interpreted as spreadsheet formulas are
 * prefixed with an apostrophe. Typed numeric and boolean values are preserved.
 */
export function toCsv(rows) {
  if (!Array.isArray(rows)) {
    throw new TypeError('CSV rows must be an array');
  }

  if (rows.length === 0) return '';

  const headers = Object.keys(rows[0] ?? {});
  if (headers.length === 0) return '';

  const records = [
    headers,
    ...rows.map((row) => headers.map((header) => row?.[header] ?? '')),
  ];

  return records
    .map((record) => record.map(quoteField).join(','))
    .join('\r\n');
}
