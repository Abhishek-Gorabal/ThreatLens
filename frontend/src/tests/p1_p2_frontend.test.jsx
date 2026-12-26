import { describe, it, expect } from 'vitest';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import fs from 'node:fs';
import path from 'node:path';

import RiskBadge, { classifySeverity } from '../components/RiskBadge';
import { parseStoredIOCMetrics, buildRiskCalculationPayload } from '../pages/RiskScoring';

describe('P1/P2 Frontend Hardening', () => {
  it('classifySeverity uses full 5-tier backend thresholds cleanly', () => {
    expect(classifySeverity(95)).toBe('CRITICAL');
    expect(classifySeverity(80)).toBe('CRITICAL');
    expect(classifySeverity(79.9)).toBe('HIGH');
    expect(classifySeverity(60)).toBe('HIGH');
    expect(classifySeverity(59.9)).toBe('MEDIUM');
    expect(classifySeverity(40)).toBe('MEDIUM');
    expect(classifySeverity(39.9)).toBe('LOW');
    expect(classifySeverity(20)).toBe('LOW');
    expect(classifySeverity(19.9)).toBe('INFORMATIONAL');
    expect(classifySeverity(0)).toBe('INFORMATIONAL');
  });

  it('Dashboard and CorrelationMatrix use 5-tier severity classification instead of 2-tier CRITICAL/HIGH', () => {
    const pagesDir = path.resolve(process.cwd(), 'src/pages');
    const dashboardSrc = fs.readFileSync(path.join(pagesDir, 'Dashboard.jsx'), 'utf8');
    const corrSrc = fs.readFileSync(path.join(pagesDir, 'CorrelationMatrix.jsx'), 'utf8');

    expect(dashboardSrc).not.toContain("evt.risk_score >= 80 ? 'CRITICAL' : 'HIGH'");
    expect(dashboardSrc).toContain('classifySeverity(evt.risk_score)');

    expect(corrSrc).not.toContain("inc.risk_score >= 80 ? 'CRITICAL' : 'HIGH'");
    expect(corrSrc).toContain('classifySeverity(inc.risk_score)');
  });

  it('IOCInvestigation handles null/undefined confidence safely without calling toFixed on null', () => {
    const iocSrc = fs.readFileSync(path.resolve(process.cwd(), 'src/pages/IOCInvestigation.jsx'), 'utf8');
    expect(iocSrc).not.toContain('{ioc.confidence.toFixed(0)}');
    expect(iocSrc).toContain('ioc.confidence !== null && ioc.confidence !== undefined');

    const htmlNull = renderToStaticMarkup(React.createElement(RiskBadge, { score: null, label: 'MEDIUM' }));
    expect(htmlNull).toContain('MEDIUM');
    expect(htmlNull).not.toContain('null');
  });

  it('parseStoredIOCMetrics preserves IOC timestamps and distinguishes missing vs zero metrics', () => {
    const parsed = parseStoredIOCMetrics({
      ioc: {
        value: 'aged.example.org',
        confidence: null,
        raw_severity: 'HIGH',
        created_at: '2026-10-01T00:00:00Z',
        enrichment: {
          reputation_score: 0,
          last_reported: '2026-10-15T12:00:00Z',
        },
        risk: { base_severity: 48.0 },
      },
      confidence: null,
      reputation_score: 0,
      correlation_strength: null,
      ml_anomaly_score: 0,
      metric_availability: {
        confidence: false,
        reputation: true,
        correlation: false,
        ml_anomaly: true,
      },
    });

    expect(parsed.confidence).toBeNull();
    expect(parsed.reputationScore).toBe(0);
    expect(parsed.correlationStrength).toBeNull();
    expect(parsed.mlAnomalyScore).toBe(0);
    expect(parsed.lastReported).toBe('2026-10-15T12:00:00Z');
    expect(parsed.createdAt).toBe('2026-10-01T00:00:00Z');
    expect(parsed.hasTimestamp).toBe(true);
    expect(parsed.rawSeverity).toBe('HIGH');

    const payload = buildRiskCalculationPayload({
      value: 'aged.example.org',
      iocType: 'domain',
      source: 'AlienVault OTX',
      confidence: parsed.confidence,
      severity: 'HIGH',
      reputationScore: parsed.reputationScore,
      correlationStrength: parsed.correlationStrength,
      mlAnomalyScore: parsed.mlAnomalyScore,
      lastReported: parsed.lastReported,
      createdAt: parsed.createdAt,
      storedRawSeverity: parsed.rawSeverity,
      storedBaseSeverity: parsed.baseSeverity,
      weights: { severity: 0.25, confidence: 0.20, reliability: 0.15, recency: 0.15, correlation: 0.25 },
    });

    expect(payload.confidence).toBeNull();
    expect(payload.reputation_score).toBe(0);
    expect(payload.correlation_strength).toBeNull();
    expect(payload.ml_anomaly_score).toBe(0);
    expect(payload.last_reported).toBe('2026-10-15T12:00:00Z');
    expect(payload.created_at).toBe('2026-10-01T00:00:00Z');
    expect(payload.use_stored_timestamps).toBe(false);
    expect(payload.raw_severity).toBe('HIGH');
  });

  it('App uses React.lazy and Suspense for code-split routes and IOCInvestigation distinguishes Unavailable vs Verified 0%', () => {
    const srcDir = path.resolve(process.cwd(), 'src');
    const appSrc = fs.readFileSync(path.join(srcDir, 'App.jsx'), 'utf8');
    const iocSrc = fs.readFileSync(path.join(srcDir, 'pages/IOCInvestigation.jsx'), 'utf8');
    const viteSrc = fs.readFileSync(path.resolve(process.cwd(), 'vite.config.js'), 'utf8');

    expect(appSrc).toContain('lazy(() => import(');
    expect(appSrc).toContain('<Suspense');
    expect(viteSrc).toContain('manualChunks');
    expect(iocSrc).toContain('Verified 0%');
    expect(iocSrc).toContain('>Unavailable<');
  });
});
