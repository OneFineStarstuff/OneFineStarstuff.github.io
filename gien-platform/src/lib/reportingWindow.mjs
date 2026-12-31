const DAY_MS = 24 * 60 * 60 * 1000;
const ISO_UTC_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function parseUtcTimestamp(value, fieldName) {
  if (typeof value !== 'string' || !ISO_UTC_TIMESTAMP.test(value)) {
    throw new TypeError(`${fieldName} must be a valid ISO-8601 UTC timestamp`);
  }

  const milliseconds = Date.parse(value);
  if (
    !Number.isFinite(milliseconds) ||
    new Date(milliseconds).toISOString() !== value
  ) {
    throw new TypeError(`${fieldName} must be a valid ISO-8601 UTC timestamp`);
  }

  return milliseconds;
}

/**
 * Create a fixed 24-hour reporting window ending at 09:00:00.000 UTC.
 * Report generation time is tracked separately from the observation window.
 */
export function createUtcDailyReportingWindow({ endAt, generatedAt }) {
  const endMs = parseUtcTimestamp(endAt, 'endAt');
  const generatedMs = parseUtcTimestamp(generatedAt, 'generatedAt');
  const endDate = new Date(endMs);

  if (
    endDate.getUTCHours() !== 9 ||
    endDate.getUTCMinutes() !== 0 ||
    endDate.getUTCSeconds() !== 0 ||
    endDate.getUTCMilliseconds() !== 0
  ) {
    throw new RangeError('Daily reporting window must end at 09:00 UTC');
  }

  if (generatedMs < endMs) {
    throw new RangeError('generatedAt must be at or after the window end');
  }

  const startAt = new Date(endMs - DAY_MS).toISOString();
  const normalizedEndAt = endDate.toISOString();

  return Object.freeze({
    id: `utc-daily:${startAt}/${normalizedEndAt}`,
    startAt,
    endAt: normalizedEndAt,
    generatedAt: new Date(generatedMs).toISOString(),
    timezone: 'UTC',
  });
}
