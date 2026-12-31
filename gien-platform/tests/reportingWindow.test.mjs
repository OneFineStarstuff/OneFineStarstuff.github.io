import test from 'node:test';
import assert from 'node:assert/strict';
import { createUtcDailyReportingWindow } from '../src/lib/reportingWindow.mjs';

test('creates a UTC reporting window from 09:00 to the next 09:00', () => {
  const window = createUtcDailyReportingWindow({
    endAt: '2026-12-22T09:00:00.000Z',
    generatedAt: '2026-12-22T09:02:00.000Z',
  });

  assert.deepEqual(window, {
    id: 'utc-daily:2026-12-21T09:00:00.000Z/2026-12-22T09:00:00.000Z',
    startAt: '2026-12-21T09:00:00.000Z',
    endAt: '2026-12-22T09:00:00.000Z',
    generatedAt: '2026-12-22T09:02:00.000Z',
    timezone: 'UTC',
  });
});

test('rejects an end time that is not exactly 09:00 UTC', () => {
  assert.throws(() => createUtcDailyReportingWindow({
    endAt: '2026-12-22T10:00:00.000Z',
    generatedAt: '2026-12-22T10:02:00.000Z',
  }), /09:00 UTC/);
});

test('rejects invalid timestamps and generation before the window closes', () => {
  assert.throws(() => createUtcDailyReportingWindow({
    endAt: 'not-a-date',
    generatedAt: '2026-12-22T09:02:00.000Z',
  }), /valid ISO-8601 UTC timestamp/);

  assert.throws(() => createUtcDailyReportingWindow({
    endAt: '2026-12-22T09:00:00.000Z',
    generatedAt: '2026-12-22T08:59:59.999Z',
  }), /at or after the window end/);
});
