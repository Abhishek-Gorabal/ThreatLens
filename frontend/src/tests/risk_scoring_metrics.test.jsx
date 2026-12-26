import { describe, it, expect } from 'vitest';
import { parseStoredIOCMetrics } from '../pages/RiskScoring';
import { formatApiErrorDetail } from '../api/client';

describe('P4 RiskScoring Missing vs Verified Zero Metrics', () => {
  it('treats missing/null correlation, ML, reputation, and confidence as unavailable (null) rather than 0', () => {
    const parsed = parseStoredIOCMetrics({
      ioc: {
        value: 'missing.example.org',
        confidence: null,
        enrichment: { threat_category: 'Unspecified Activity' },
      },
      confidence: null,
      reputation_score: null,
      correlation_strength: null,
      ml_anomaly_score: null,
      metric_availability: {
        confidence: false,
        reputation: false,
        correlation: false,
        ml_anomaly: false,
      },
    });

    expect(parsed.confidence).toBeNull();
    expect(parsed.reputationScore).toBeNull();
    expect(parsed.correlationStrength).toBeNull();
    expect(parsed.mlAnomalyScore).toBeNull();
    expect(parsed.availability).toEqual({
      confidence: false,
      reputation: false,
      correlation: false,
      mlAnomaly: false,
    });
    expect(parsed.missingLabels).toEqual([
      'Confidence',
      'Reputation Score',
      'Correlation Strength',
      'ML Anomaly Score',
    ]);
  });

  it('preserves verified zero values accurately when metric_availability is true', () => {
    const parsed = parseStoredIOCMetrics({
      ioc: {
        value: 'verified-zero.example.org',
        confidence: 0,
        enrichment: { reputation_score: 0 },
      },
      confidence: 0,
      reputation_score: 0,
      correlation_strength: 0,
      ml_anomaly_score: 0,
      metric_availability: {
        confidence: true,
        reputation: true,
        correlation: true,
        ml_anomaly: true,
      },
    });

    expect(parsed.confidence).toBe(0);
    expect(parsed.reputationScore).toBe(0);
    expect(parsed.correlationStrength).toBe(0);
    expect(parsed.mlAnomalyScore).toBe(0);
    expect(parsed.availability).toEqual({
      confidence: true,
      reputation: true,
      correlation: true,
      mlAnomaly: true,
    });
    expect(parsed.missingLabels).toEqual([]);
  });

  it('returns exact populated metric values without coercion', () => {
    const parsed = parseStoredIOCMetrics({
      ioc: {
        value: '198.51.100.99',
        confidence: 88,
        enrichment: { reputation_score: 91 },
      },
      confidence: 88,
      reputation_score: 91,
      correlation_strength: 64,
      ml_anomaly_score: 42.5,
      metric_availability: {
        confidence: true,
        reputation: true,
        correlation: true,
        ml_anomaly: true,
      },
    });

    expect(parsed.confidence).toBe(88);
    expect(parsed.reputationScore).toBe(91);
    expect(parsed.correlationStrength).toBe(64);
    expect(parsed.mlAnomalyScore).toBe(42.5);
    expect(parsed.missingLabels).toEqual([]);
  });

  it('formats FastAPI 422 validation error detail arrays into readable text instead of [object Object]', () => {
    const message = formatApiErrorDetail(
      {
        detail: [
          {
            type: 'string_too_short',
            loc: ['body', 'value'],
            msg: 'String should have at least 1 character',
          },
        ],
      },
      422
    );
    expect(message).toBe('value: String should have at least 1 character');
    expect(message).not.toContain('[object Object]');
  });
});
