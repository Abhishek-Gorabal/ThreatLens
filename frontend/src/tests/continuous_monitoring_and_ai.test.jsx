import { describe, it, expect } from 'vitest';

describe('ThreatLens Continuous Monitoring & AI-Assisted Detection Frontend Logic', () => {
  it('correctly validates admin permission for continuous collector controls', () => {
    const canControlCollector = (userRole) => userRole === 'admin';

    expect(canControlCollector('admin')).toBe(true);
    expect(canControlCollector('analyst')).toBe(false);
    expect(canControlCollector(null)).toBe(false);
    expect(canControlCollector(undefined)).toBe(false);
  });

  it('correctly maps collector status indicators', () => {
    const resolveCollectorBadge = (isRunning) => {
      if (isRunning) {
        return {
          label: 'ACTIVE (Tailing)',
          colorClass: 'bg-emerald-950 text-emerald-300 border-emerald-800',
          pulse: true
        };
      }
      return {
        label: 'IDLE (Stopped)',
        colorClass: 'bg-slate-800 text-slate-400 border-slate-700',
        pulse: false
      };
    };

    const active = resolveCollectorBadge(true);
    expect(active.label).toBe('ACTIVE (Tailing)');
    expect(active.pulse).toBe(true);

    const idle = resolveCollectorBadge(false);
    expect(idle.label).toBe('IDLE (Stopped)');
    expect(idle.pulse).toBe(false);
  });

  it('maps AI threat categories to appropriate alert badges and colors', () => {
    const resolveCategoryBadge = (category) => {
      switch (category) {
        case 'C2_BEACON':
          return 'bg-rose-950 text-rose-300 border-rose-800';
        case 'DATA_EXFILTRATION':
          return 'bg-amber-950 text-amber-300 border-amber-800';
        case 'PORT_SCAN':
          return 'bg-blue-950 text-blue-300 border-blue-800';
        case 'BRUTE_FORCE':
          return 'bg-orange-950 text-orange-300 border-orange-800';
        case 'UNCONFIRMED_ANOMALY':
        default:
          return 'bg-purple-950 text-purple-300 border-purple-800';
      }
    };

    expect(resolveCategoryBadge('C2_BEACON')).toContain('rose');
    expect(resolveCategoryBadge('DATA_EXFILTRATION')).toContain('amber');
    expect(resolveCategoryBadge('PORT_SCAN')).toContain('blue');
    expect(resolveCategoryBadge('BRUTE_FORCE')).toContain('orange');
    expect(resolveCategoryBadge('UNCONFIRMED_ANOMALY')).toContain('purple');
  });

  it('differentiates confirmed vs uncertain AI predictions', () => {
    const evaluateConfidenceLevel = (confidence, category) => {
      if (category === 'UNCONFIRMED_ANOMALY' || confidence < 70.0) {
        return { isUncertain: true, label: 'Uncertain / Review Required' };
      }
      return { isUncertain: false, label: 'High Confidence Threat' };
    };

    expect(evaluateConfidenceLevel(92.0, 'C2_BEACON').isUncertain).toBe(false);
    expect(evaluateConfidenceLevel(65.0, 'PORT_SCAN').isUncertain).toBe(true);
    expect(evaluateConfidenceLevel(85.0, 'UNCONFIRMED_ANOMALY').isUncertain).toBe(true);
  });

  it('formats explainable AI feature evidence for analyst inspection', () => {
    const formatEvidencePills = (reasons) => {
      if (!reasons || reasons.length === 0) {
        return ['Baseline consistent; no anomalous deviations'];
      }
      return reasons.map((r) => r.trim());
    };

    const reasons = [
      'Asymmetric outbound volume (850,000 bytes sent, 98.6% ratio)',
      'High domain Shannon entropy (3.84 bits) indicating DGA/tunneling',
      'Known high-risk C2/backdoor port 4444'
    ];

    const pills = formatEvidencePills(reasons);
    expect(pills.length).toBe(3);
    expect(pills[0]).toContain('Asymmetric outbound volume');
    expect(pills[1]).toContain('Shannon entropy');
    expect(pills[2]).toContain('port 4444');
  });
});
