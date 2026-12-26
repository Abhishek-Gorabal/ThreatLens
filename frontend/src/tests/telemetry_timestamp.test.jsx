import { describe, it, expect } from 'vitest';
import { formatTelemetryTimestamp } from '../pages/TelemetryLogs';

describe('Network Telemetry Timestamp Full Date and Time Formatting (Priority 2)', () => {
  it('formats an ISO timestamp string into YYYY-MM-DD HH:mm:ss', () => {
    const input = '2026-11-20T17:32:37Z';
    const d = new Date(input);
    const expectedYear = d.getFullYear();
    const expectedMonth = String(d.getMonth() + 1).padStart(2, '0');
    const expectedDay = String(d.getDate()).padStart(2, '0');
    const expectedHours = String(d.getHours()).padStart(2, '0');
    const expectedMinutes = String(d.getMinutes()).padStart(2, '0');
    const expectedSeconds = String(d.getSeconds()).padStart(2, '0');
    const expected = `${expectedYear}-${expectedMonth}-${expectedDay} ${expectedHours}:${expectedMinutes}:${expectedSeconds}`;

    const formatted = formatTelemetryTimestamp(input);
    expect(formatted).toBe(expected);
    expect(formatted).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
  });

  it('correctly zero-pads single-digit month, day, hour, minute, and second', () => {
    // Construct local date: May 4, 2026 07:08:09
    const localDate = new Date(2026, 4, 4, 7, 8, 9);
    const formatted = formatTelemetryTimestamp(localDate);
    expect(formatted).toBe('2026-05-04 07:08:09');
  });

  it('supports MongoDB-style {$date: "..."} objects', () => {
    const mongoDateObj = { $date: '2026-11-18T03:14:43' };
    const d = new Date('2026-11-18T03:14:43');
    const expectedYear = d.getFullYear();
    const expectedMonth = String(d.getMonth() + 1).padStart(2, '0');
    const expectedDay = String(d.getDate()).padStart(2, '0');
    const expectedHours = String(d.getHours()).padStart(2, '0');
    const expectedMinutes = String(d.getMinutes()).padStart(2, '0');
    const expectedSeconds = String(d.getSeconds()).padStart(2, '0');
    const expected = `${expectedYear}-${expectedMonth}-${expectedDay} ${expectedHours}:${expectedMinutes}:${expectedSeconds}`;

    const formatted = formatTelemetryTimestamp(mongoDateObj);
    expect(formatted).toBe(expected);
  });

  it('handles numeric epoch timestamps in milliseconds', () => {
    const epochMs = 1795132800000; // Fixed timestamp
    const d = new Date(epochMs);
    const expectedYear = d.getFullYear();
    const expectedMonth = String(d.getMonth() + 1).padStart(2, '0');
    const expectedDay = String(d.getDate()).padStart(2, '0');
    const expectedHours = String(d.getHours()).padStart(2, '0');
    const expectedMinutes = String(d.getMinutes()).padStart(2, '0');
    const expectedSeconds = String(d.getSeconds()).padStart(2, '0');
    const expected = `${expectedYear}-${expectedMonth}-${expectedDay} ${expectedHours}:${expectedMinutes}:${expectedSeconds}`;

    const formatted = formatTelemetryTimestamp(epochMs);
    expect(formatted).toBe(expected);
  });

  it('returns — for null, undefined, or empty timestamps', () => {
    expect(formatTelemetryTimestamp(null)).toBe('—');
    expect(formatTelemetryTimestamp(undefined)).toBe('—');
    expect(formatTelemetryTimestamp('')).toBe('—');
  });

  it('returns — for invalid date strings', () => {
    expect(formatTelemetryTimestamp('not-a-valid-date')).toBe('—');
    expect(formatTelemetryTimestamp('2026-99-99T99:99:99')).toBe('—');
  });

  it('preserves existing timezone interpretation without converting to UTC', () => {
    // If a date is given, it must use the same local hours as the previous toLocaleTimeString()
    const testDate = new Date('2026-11-20T17:32:37Z');
    const localHour = String(testDate.getHours()).padStart(2, '0');
    const localMinute = String(testDate.getMinutes()).padStart(2, '0');
    const localSecond = String(testDate.getSeconds()).padStart(2, '0');

    const formatted = formatTelemetryTimestamp(testDate);
    expect(formatted).toContain(`${localHour}:${localMinute}:${localSecond}`);
  });
});
