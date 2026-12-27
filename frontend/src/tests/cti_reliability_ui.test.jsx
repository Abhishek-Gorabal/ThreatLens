import { describe, it, expect } from 'vitest';
import { formatSyncNotice } from '../api/client';

function resolveOriginLabel(dataOrigin, isSimulated = false) {
  if (dataOrigin === 'live_api') return 'Live API intelligence';
  if (dataOrigin === 'cached_feed') return 'Disk cache';
  if (dataOrigin === 'curated_fallback') return 'Curated fallback';
  if (dataOrigin === 'live_capture') return 'Live host connection metadata';
  if (dataOrigin === 'imported_file') return 'Imported file evidence';
  if (isSimulated || dataOrigin === 'synthetic' || dataOrigin === 'synthetic_sample') return 'Synthetic sample';
  return 'Provenance unknown';
}

describe('CTI Reliability UI Status Mapping', () => {
  it('formats shared Navbar/Sidebar sync notices consistently from API response fields', () => {
    expect(formatSyncNotice({ status: 'success', indicators_updated: 7, inserted_count: 2, updated_count: 5 }))
      .toEqual({ type: 'success', text: 'Synced (7 updated)' });
    expect(formatSyncNotice({ status: 'success', inserted_count: 0, updated_count: 4 }))
      .toEqual({ type: 'success', text: 'Synced (4 updated)' });
    expect(formatSyncNotice({ status: 'partial_success', indicators_updated: 3 }))
      .toEqual({ type: 'warning', text: 'Partial sync (3 updated)' });
    expect(formatSyncNotice({ status: 'no_eligible_providers', indicators_updated: 0 }))
      .toEqual({ type: 'warning', text: 'No eligible bulk feeds' });
    expect(formatSyncNotice({ status: 'failed', indicators_updated: 0 }))
      .toEqual({ type: 'error', text: 'Sync failed (0 updated)' });
  });

  it('separates live_api, cached_feed, curated_fallback, synthetic, and unknown provenance', () => {
    expect(resolveOriginLabel('live_api')).toBe('Live API intelligence');
    expect(resolveOriginLabel('cached_feed')).toBe('Disk cache');
    expect(resolveOriginLabel('curated_fallback')).toBe('Curated fallback');
    expect(resolveOriginLabel('synthetic')).toBe('Synthetic sample');
    expect(resolveOriginLabel('synthetic_sample')).toBe('Synthetic sample');
    expect(resolveOriginLabel(undefined, false)).toBe('Provenance unknown');
  });
});
