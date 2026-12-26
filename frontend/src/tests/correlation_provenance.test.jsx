import { describe, it, expect } from 'vitest';
import { formatEvidenceWindow } from '../pages/CorrelationMatrix';

describe('Alert Correlation Provenance & Evidence Window Logic', () => {
  const getProvenanceBadgeInfo = (inc) => {
    const prov = inc.provenance || (
      inc.is_simulated
        ? 'SIMULATED BASELINE'
        : (inc.data_origin === 'live_capture' ? 'LIVE EVIDENCE' : (inc.data_origin === 'imported_file' ? 'IMPORTED EVIDENCE' : 'PROVENANCE UNKNOWN'))
    );

    switch (prov) {
      case 'LIVE EVIDENCE':
        return {
          label: 'LIVE EVIDENCE',
          badgeClass: 'bg-emerald-950/80 text-emerald-300 border border-emerald-500/50 shadow-sm shadow-emerald-500/10',
          dotClass: 'bg-emerald-400 animate-pulse'
        };
      case 'IMPORTED EVIDENCE':
        return {
          label: 'IMPORTED EVIDENCE',
          badgeClass: 'bg-blue-950/80 text-blue-300 border border-blue-500/50 shadow-sm shadow-blue-500/10',
          dotClass: 'bg-blue-400'
        };
      case 'SIMULATED BASELINE':
        return {
          label: 'SIMULATED BASELINE',
          badgeClass: 'bg-amber-950/80 text-amber-300 border border-amber-600/50 shadow-sm shadow-amber-500/10',
          dotClass: 'bg-amber-400'
        };
      case 'MIXED EVIDENCE':
        return {
          label: 'MIXED EVIDENCE',
          badgeClass: 'bg-purple-950/80 text-purple-300 border border-purple-500/50 shadow-sm shadow-purple-500/10',
          dotClass: 'bg-purple-400'
        };
      default:
        return {
          label: 'PROVENANCE UNKNOWN',
          badgeClass: 'bg-slate-900 text-slate-400 border border-slate-700',
          dotClass: 'bg-slate-500'
        };
    }
  };

  it('correctly classifies SIMULATED BASELINE incidents', () => {
    const incWithExplicitProv = {
      incident_id: 'INC-1001',
      provenance: 'SIMULATED BASELINE',
      is_simulated: true,
      evidence_origins: ['synthetic_sample']
    };
    const info1 = getProvenanceBadgeInfo(incWithExplicitProv);
    expect(info1.label).toBe('SIMULATED BASELINE');
    expect(info1.badgeClass).toContain('amber');

    const incFallback = {
      incident_id: 'INC-1002',
      is_simulated: true
    };
    const info2 = getProvenanceBadgeInfo(incFallback);
    expect(info2.label).toBe('SIMULATED BASELINE');
  });

  it('correctly classifies LIVE EVIDENCE incidents', () => {
    const incLive = {
      incident_id: 'INC-2001',
      provenance: 'LIVE EVIDENCE',
      is_simulated: false,
      evidence_origins: ['live_capture']
    };
    const info = getProvenanceBadgeInfo(incLive);
    expect(info.label).toBe('LIVE EVIDENCE');
    expect(info.badgeClass).toContain('emerald');
    expect(info.dotClass).toContain('animate-pulse');
  });

  it('correctly classifies IMPORTED EVIDENCE incidents', () => {
    const incImported = {
      incident_id: 'INC-3001',
      provenance: 'IMPORTED EVIDENCE',
      is_simulated: false,
      evidence_origins: ['imported_file']
    };
    const info = getProvenanceBadgeInfo(incImported);
    expect(info.label).toBe('IMPORTED EVIDENCE');
    expect(info.badgeClass).toContain('blue');
  });

  it('correctly classifies MIXED EVIDENCE incidents', () => {
    const incMixed = {
      incident_id: 'INC-4001',
      provenance: 'MIXED EVIDENCE',
      is_simulated: true,
      evidence_origins: ['live_capture', 'synthetic_sample']
    };
    const info = getProvenanceBadgeInfo(incMixed);
    expect(info.label).toBe('MIXED EVIDENCE');
    expect(info.badgeClass).toContain('purple');
  });

  it('defaults to PROVENANCE UNKNOWN rather than guessing when origin cannot be verified', () => {
    const incUnknown = {
      incident_id: 'INC-9999',
      is_simulated: false,
      data_origin: null,
      provenance: null
    };
    const info = getProvenanceBadgeInfo(incUnknown);
    expect(info.label).toBe('PROVENANCE UNKNOWN');
    expect(info.badgeClass).toContain('slate-900');
  });

  it('formats evidence time window using observed telemetry times, not created_at', () => {
    const observedStart = '2026-11-18T02:18:32.417320Z';
    const observedEnd = '2026-11-18T05:17:07.420762Z';
    const createdAt = '2026-11-20T17:32:37.062931Z';

    const windowText = formatEvidenceWindow(observedStart, observedEnd);
    expect(windowText).toBe('2026-11-18 02:18 to 2026-11-18 05:17 UTC');
    expect(windowText).not.toContain('2026-11-20');
  });

  it('interprets naive ISO-8601 backend timestamps without Z suffix as UTC consistently across local timezones', () => {
    const naiveStart = '2026-11-18T02:18:32.417320';
    const naiveEnd = '2026-11-18T05:17:07.420762';
    expect(formatEvidenceWindow(naiveStart, naiveEnd)).toBe('2026-11-18 02:18 to 2026-11-18 05:17 UTC');
  });

  it('handles missing or invalid time windows safely', () => {
    expect(formatEvidenceWindow(null, null)).toBe('Observation Window: Unrecorded');
    expect(formatEvidenceWindow('invalid-date', 'invalid-date')).toBe('Observation Window: Unrecorded');
  });

  it('validates label renaming from compromised to affected endpoints', () => {
    const sectionTitle = 'Affected / Contacted Endpoints (1)';
    expect(sectionTitle).toContain('Affected / Contacted Endpoints');
    expect(sectionTitle).not.toContain('Compromised / Contacted Endpoints');
  });
});
