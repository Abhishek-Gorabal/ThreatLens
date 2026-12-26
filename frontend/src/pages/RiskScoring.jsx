import React, { useState, useEffect } from 'react';
import {
  Calculator,
  Sliders,
  Cpu,
  HelpCircle,
  CheckCircle,
  Info,
  ShieldCheck,
  Zap,
  AlertTriangle
} from 'lucide-react';
import { api } from '../api/client';
import RiskBadge from '../components/RiskBadge';

export function parseStoredIOCMetrics(res) {
  const ioc = res?.ioc || {};
  const avail = res?.metric_availability || {};
  const hasFiniteNumber = (v) => v !== null && v !== undefined && v !== '' && Number.isFinite(Number(v));

  const rawConf = res && 'confidence' in res ? res.confidence : ioc.confidence;
  const hasConfidence = avail.confidence !== undefined
    ? Boolean(avail.confidence) && hasFiniteNumber(rawConf)
    : hasFiniteNumber(rawConf);
  const confidence = hasConfidence ? Number(rawConf) : null;

  const rawRep = res && 'reputation_score' in res ? res.reputation_score : ioc.enrichment?.reputation_score;
  const hasReputation = avail.reputation !== undefined
    ? Boolean(avail.reputation) && hasFiniteNumber(rawRep)
    : hasFiniteNumber(rawRep);
  const reputationScore = hasReputation ? Number(rawRep) : null;

  const hasCorrelation = avail.correlation !== undefined
    ? Boolean(avail.correlation) && hasFiniteNumber(res?.correlation_strength)
    : hasFiniteNumber(res?.correlation_strength);
  const correlationStrength = hasCorrelation ? Number(res?.correlation_strength) : null;

  const hasMl = avail.ml_anomaly !== undefined
    ? Boolean(avail.ml_anomaly) && hasFiniteNumber(res?.ml_anomaly_score)
    : hasFiniteNumber(res?.ml_anomaly_score);
  const mlAnomalyScore = hasMl ? Number(res?.ml_anomaly_score) : null;

  const lastReported = ioc.enrichment?.last_reported ?? null;
  const createdAt = ioc.created_at ?? null;
  const hasTimestamp = Boolean(lastReported || createdAt);
  const rawSeverity = ioc.raw_severity ?? null;
  const baseSeverity = hasFiniteNumber(ioc.risk?.base_severity) ? Number(ioc.risk.base_severity) : null;

  const missingLabels = [];
  if (!hasConfidence) missingLabels.push('Confidence');
  if (!hasReputation) missingLabels.push('Reputation Score');
  if (!hasCorrelation) missingLabels.push('Correlation Strength');
  if (!hasMl) missingLabels.push('ML Anomaly Score');

  return {
    confidence,
    reputationScore,
    correlationStrength,
    mlAnomalyScore,
    lastReported,
    createdAt,
    hasTimestamp,
    rawSeverity,
    baseSeverity,
    availability: {
      confidence: hasConfidence,
      reputation: hasReputation,
      correlation: hasCorrelation,
      mlAnomaly: hasMl,
    },
    missingLabels,
  };
}

export function buildRiskCalculationPayload({
  value,
  iocType,
  source,
  confidence,
  severity,
  reputationScore,
  correlationStrength,
  mlAnomalyScore,
  lastReported,
  createdAt,
  storedRawSeverity = null,
  storedBaseSeverity = null,
  storedReputation = null,
  weights,
}) {
  const payload = {
    value,
    ioc_type: iocType,
    source,
    confidence: confidence === null || confidence === undefined ? null : Number(confidence),
    severity,
    reputation_score: reputationScore === null || reputationScore === undefined ? null : Number(reputationScore),
    correlation_strength: correlationStrength === null || correlationStrength === undefined ? null : Number(correlationStrength),
    ml_anomaly_score: mlAnomalyScore === null || mlAnomalyScore === undefined ? null : Number(mlAnomalyScore),
    last_reported: lastReported || null,
    created_at: createdAt || null,
    use_stored_timestamps: false,
    weights: {
      severity: Number(weights.severity),
      confidence: Number(weights.confidence),
      reliability: Number(weights.reliability),
      recency: Number(weights.recency),
      correlation: Number(weights.correlation),
    },
  };
  if (storedRawSeverity !== null && storedRawSeverity !== undefined) {
    payload.raw_severity = storedRawSeverity;
  } else if (storedBaseSeverity !== null && storedBaseSeverity !== undefined) {
    payload.legacy_base_severity = storedBaseSeverity;
    if (storedReputation !== null && storedReputation !== undefined) {
      payload.previous_reputation = storedReputation;
    }
  }
  return payload;
}

export default function RiskScoring() {
  // Input parameters
  const [value, setValue] = useState('194.26.29.112');
  const [iocType, setIocType] = useState('ip');
  const [source, setSource] = useState('AbuseIPDB');
  const [confidence, setConfidence] = useState(90);
  const [severity, setSeverity] = useState('HIGH');
  const [reputationScore, setReputationScore] = useState(85);
  const [correlationStrength, setCorrelationStrength] = useState(70);
  const [mlAnomalyScore, setMlAnomalyScore] = useState(65);
  const [lastReported, setLastReported] = useState(null);
  const [createdAt, setCreatedAt] = useState(null);
  const [timestampInput, setTimestampInput] = useState('');
  const [storedRawSeverity, setStoredRawSeverity] = useState(null);
  const [storedBaseSeverity, setStoredBaseSeverity] = useState(null);
  const [storedReputation, setStoredReputation] = useState(null);
  const [metricStatus, setMetricStatus] = useState({
    confidence: 'manual',
    reputation: 'manual',
    correlation: 'manual',
    mlAnomaly: 'manual',
    timestamp: 'unavailable',
  });

  // Weights
  const [wSeverity, setWSeverity] = useState(0.25);
  const [wConfidence, setWConfidence] = useState(0.20);
  const [wReliability, setWReliability] = useState(0.15);
  const [wRecency, setWRecency] = useState(0.15);
  const [wCorrelation, setWCorrelation] = useState(0.25);

  const [calculationResult, setCalculationResult] = useState(null);
  const [calculationError, setCalculationError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [lookingUp, setLookingUp] = useState(false);
  const [storedNotice, setStoredNotice] = useState(null);

  const handleLoadStoredIOC = async () => {
    const trimmed = value.trim();
    if (!trimmed) return;
    setLookingUp(true);
    setStoredNotice(null);
    try {
      const res = await api.lookupIOC(trimmed);
      const ioc = res?.ioc;
      if (ioc) {
        if (ioc.value) setValue(ioc.value);
        if (ioc.ioc_type) setIocType(ioc.ioc_type);
        if (ioc.source) setSource(ioc.source);
        setSeverity(ioc.raw_severity || ioc.severity || 'MEDIUM');

        const parsed = parseStoredIOCMetrics(res);
        setConfidence(parsed.confidence);
        setReputationScore(parsed.reputationScore);
        setCorrelationStrength(parsed.correlationStrength);
        setMlAnomalyScore(parsed.mlAnomalyScore);
        setLastReported(parsed.lastReported);
        setCreatedAt(parsed.createdAt);
        setTimestampInput(parsed.lastReported || parsed.createdAt || '');
        setStoredRawSeverity(parsed.rawSeverity);
        setStoredBaseSeverity(parsed.baseSeverity);
        setStoredReputation(parsed.reputationScore);
        setMetricStatus({
          confidence: parsed.availability.confidence ? 'stored' : 'unavailable',
          reputation: parsed.availability.reputation ? 'stored' : 'unavailable',
          correlation: parsed.availability.correlation ? 'stored' : 'unavailable',
          mlAnomaly: parsed.availability.mlAnomaly ? 'stored' : 'unavailable',
          timestamp: parsed.hasTimestamp ? 'stored' : 'unavailable',
        });

        const missingAll = parsed.hasTimestamp
          ? parsed.missingLabels
          : [...parsed.missingLabels, 'Observation Timestamp'];
        if (missingAll.length > 0) {
          setStoredNotice({
            type: 'warning',
            text: `Loaded stored IOC '${ioc.value}' (${ioc.data_origin || 'persisted'}). Unavailable stored metrics (not verified 0% / not assumed T=100): ${missingAll.join(', ')}.`
          });
        } else {
          setStoredNotice({
            type: 'info',
            text: `Loaded stored IOC '${ioc.value}' (${ioc.data_origin || 'persisted'}) with verified stored metrics and preserved timestamp.`
          });
        }
      }
    } catch (err) {
      setStoredNotice({
        type: 'error',
        text: err.message || 'Stored IOC not found.'
      });
    } finally {
      setLookingUp(false);
    }
  };

  const performCalculation = async () => {
    if (!value.trim()) {
      setLoading(false);
      setCalculationResult(null);
      setCalculationError('Target indicator cannot be empty');
      return;
    }
    setLoading(true);
    try {
      const payload = buildRiskCalculationPayload({
        value,
        iocType,
        source,
        confidence,
        severity,
        reputationScore,
        correlationStrength,
        mlAnomalyScore,
        lastReported,
        createdAt,
        storedRawSeverity,
        storedBaseSeverity,
        storedReputation,
        weights: {
          severity: wSeverity,
          confidence: wConfidence,
          reliability: wReliability,
          recency: wRecency,
          correlation: wCorrelation,
        },
      });
      const res = await api.calculateRisk(payload);
      setCalculationResult(res);
      setCalculationError(null);
    } catch (err) {
      console.error('Scoring calculation error:', err);
      setCalculationResult(null);
      setCalculationError(err.message || 'Invalid indicator format');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    performCalculation();
  }, [
    value, iocType, source, confidence, severity, reputationScore,
    correlationStrength, mlAnomalyScore, lastReported, createdAt,
    storedRawSeverity, storedBaseSeverity, storedReputation,
    wSeverity, wConfidence, wReliability, wRecency, wCorrelation
  ]);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-xl font-bold text-white tracking-tight">
          Explainable Weighted Risk Scoring & AI Engine (Obj 4 & 5)
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Mathematical multi-criteria risk formula combining feed severity, confidence, reliability, recency, and correlation strength
        </p>
      </div>

      {/* Formula Presentation Bar */}
      <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-4 font-mono text-xs">
        <div className="flex items-center gap-2">
          <Calculator className="w-5 h-5 text-cyan-400" />
          <span className="text-slate-400">Approved Formula:</span>
          <span className="text-cyan-300 font-bold bg-slate-950 px-2.5 py-1 rounded border border-slate-800">
            Risk = 100 × (w_s·S + w_c·C + w_r·R + w_t·T + w_k·K)
          </span>
        </div>
        <div className="text-slate-400 text-[11px]">
          Weights sum normalized to <span className="text-white font-bold">1.00</span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left Workbench Controls (7 Columns) */}
        <div className="lg:col-span-7 space-y-5 rounded-xl bg-slate-900/60 border border-slate-800 p-5">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Sliders className="w-4 h-4 text-cyan-400" />
              <span>Threat Attributes & AI Anomaly Parameters</span>
            </h3>
            <span className="text-[11px] text-slate-400 font-mono">Dynamic Inputs</span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">Target Indicator</label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={value}
                  onChange={(e) => {
                    setValue(e.target.value);
                    setStoredNotice(null);
                    if (metricStatus.timestamp === 'stored') {
                      setLastReported(null);
                      setCreatedAt(null);
                      setTimestampInput('');
                      setStoredRawSeverity(null);
                      setStoredBaseSeverity(null);
                      setStoredReputation(null);
                      setMetricStatus((prev) => ({ ...prev, timestamp: 'unavailable' }));
                    }
                  }}
                  className="flex-1 min-w-0 bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white font-mono focus:outline-none focus:border-cyan-500"
                />
                <button
                  type="button"
                  onClick={handleLoadStoredIOC}
                  disabled={lookingUp || !value.trim()}
                  className="px-2.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-semibold text-cyan-300 shrink-0 disabled:opacity-50"
                >
                  {lookingUp ? 'Loading...' : 'Load Stored'}
                </button>
              </div>
              {storedNotice && (
                <p className={`text-[11px] mt-1 font-mono ${storedNotice.type === 'error' || storedNotice.type === 'warning' ? 'text-amber-400' : 'text-emerald-400'}`}>
                  {storedNotice.text}
                </p>
              )}
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-400 mb-1">CTI Collector Source</label>
              <select
                value={source}
                onChange={(e) => setSource(e.target.value)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-cyan-500 font-mono"
              >
                <option value="VirusTotal">VirusTotal (Reliability: 0.95)</option>
                <option value="AbuseIPDB">AbuseIPDB (Reliability: 0.90)</option>
                <option value="Feodo Tracker (abuse.ch)">Feodo Tracker (Reliability: 0.92)</option>
                <option value="URLhaus (abuse.ch)">URLhaus (Reliability: 0.90)</option>
                <option value="AlienVault OTX">AlienVault OTX (Reliability: 0.85)</option>
                <option value="Analyst On-Demand">Analyst On-Demand</option>
                <option value="Analyst Manual Submission">Analyst Manual Submission</option>
                <option value="Simulated CTI Feed">Simulated CTI Feed (Reliability: 0.75)</option>
                {![
                  'VirusTotal',
                  'AbuseIPDB',
                  'Feodo Tracker (abuse.ch)',
                  'URLhaus (abuse.ch)',
                  'AlienVault OTX',
                  'Analyst On-Demand',
                  'Analyst Manual Submission',
                  'Simulated CTI Feed',
                ].includes(source) && <option value={source}>{source}</option>}
              </select>
            </div>
          </div>

          {/* Sliders for Factors */}
          <div className="space-y-4 pt-2">
            <div>
              <div className="flex justify-between text-xs mb-1">
                <span className="text-slate-300">Feed Reported Confidence (C)</span>
                {confidence === null ? (
                  <span className="font-mono font-bold text-amber-400">Unavailable (No Stored Data)</span>
                ) : (
                  <span className="font-mono font-bold text-cyan-400">
                    {confidence}%{metricStatus.confidence === 'stored' && confidence === 0 ? ' (Verified 0%)' : ''}
                  </span>
                )}
              </div>
              <input
                type="range"
                min="0"
                max="100"
                value={confidence ?? 0}
                onChange={(e) => {
                  setConfidence(Number(e.target.value));
                  setMetricStatus((prev) => ({ ...prev, confidence: 'manual' }));
                }}
                className={`w-full accent-cyan-500 bg-slate-950 h-2 rounded-lg cursor-pointer ${confidence === null ? 'opacity-50' : ''}`}
              />
            </div>

            <div>
              <div className="flex justify-between text-xs mb-1">
                <span className="text-slate-300">Base Reputation Score (S)</span>
                {reputationScore === null ? (
                  <span className="font-mono font-bold text-amber-400">Unavailable (No Stored Data)</span>
                ) : (
                  <span className="font-mono font-bold text-amber-400">
                    {reputationScore}%{metricStatus.reputation === 'stored' && reputationScore === 0 ? ' (Verified 0%)' : ''}
                  </span>
                )}
              </div>
              <input
                type="range"
                min="0"
                max="100"
                value={reputationScore ?? 0}
                onChange={(e) => {
                  setReputationScore(Number(e.target.value));
                  setMetricStatus((prev) => ({ ...prev, reputation: 'manual' }));
                }}
                className={`w-full accent-amber-500 bg-slate-950 h-2 rounded-lg cursor-pointer ${reputationScore === null ? 'opacity-50' : ''}`}
              />
            </div>

            <div>
              <div className="flex justify-between text-xs mb-1">
                <span className="text-slate-300">Local Correlation Strength (K)</span>
                {correlationStrength === null ? (
                  <span className="font-mono font-bold text-amber-400">Unavailable (No Stored Data)</span>
                ) : (
                  <span className="font-mono font-bold text-rose-400">
                    {correlationStrength}%{metricStatus.correlation === 'stored' && correlationStrength === 0 ? ' (Verified 0%)' : ''}
                  </span>
                )}
              </div>
              <input
                type="range"
                min="0"
                max="100"
                value={correlationStrength ?? 0}
                onChange={(e) => {
                  setCorrelationStrength(Number(e.target.value));
                  setMetricStatus((prev) => ({ ...prev, correlation: 'manual' }));
                }}
                className={`w-full accent-rose-500 bg-slate-950 h-2 rounded-lg cursor-pointer ${correlationStrength === null ? 'opacity-50' : ''}`}
              />
            </div>

            <div>
              <div className="flex justify-between text-xs mb-1">
                <span className="text-slate-300 flex items-center gap-1.5">
                  <Cpu className="w-3.5 h-3.5 text-purple-400" />
                  <span>AI / ML IsolationForest Anomaly Score</span>
                </span>
                {mlAnomalyScore === null ? (
                  <span className="font-mono font-bold text-amber-400">Unavailable (No Stored Data)</span>
                ) : (
                  <span className="font-mono font-bold text-purple-400">
                    {mlAnomalyScore}%{metricStatus.mlAnomaly === 'stored' && mlAnomalyScore === 0 ? ' (Verified 0%)' : ''}
                  </span>
                )}
              </div>
              <input
                type="range"
                min="0"
                max="100"
                value={mlAnomalyScore ?? 0}
                onChange={(e) => {
                  setMlAnomalyScore(Number(e.target.value));
                  setMetricStatus((prev) => ({ ...prev, mlAnomaly: 'manual' }));
                }}
                className={`w-full accent-purple-500 bg-slate-950 h-2 rounded-lg cursor-pointer ${mlAnomalyScore === null ? 'opacity-50' : ''}`}
              />
            </div>
            <div>
              <div className="flex justify-between text-xs mb-1">
                <span className="text-slate-300">Observation Sighting Timestamp (T)</span>
                {lastReported || createdAt ? (
                  <span className="font-mono font-bold text-emerald-400">
                    {lastReported ? 'Last Reported (UTC)' : 'Created At (UTC)'}
                  </span>
                ) : (
                  <span className="font-mono font-bold text-amber-400">Unavailable (No Timestamp)</span>
                )}
              </div>
              <div className="flex gap-2">
                <input
                  type="text"
                  placeholder="ISO-8601 UTC (e.g. 2026-11-10T12:00:00Z)"
                  value={timestampInput}
                  onChange={(e) => setTimestampInput(e.target.value)}
                  onBlur={() => {
                    const trimmedTs = timestampInput.trim();
                    setLastReported(trimmedTs || null);
                    setCreatedAt(null);
                    setMetricStatus((prev) => ({
                      ...prev,
                      timestamp: trimmedTs ? 'manual' : 'unavailable',
                    }));
                  }}
                  className="flex-1 min-w-0 bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs text-white placeholder-slate-600 font-mono focus:outline-none focus:border-cyan-500"
                />
                <button
                  type="button"
                  onClick={() => {
                    const nowIso = new Date().toISOString();
                    setTimestampInput(nowIso);
                    setLastReported(nowIso);
                    setCreatedAt(null);
                    setMetricStatus((prev) => ({ ...prev, timestamp: 'manual' }));
                  }}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-semibold text-cyan-300 shrink-0"
                >
                  Use Now
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setTimestampInput('');
                    setLastReported(null);
                    setCreatedAt(null);
                    setMetricStatus((prev) => ({ ...prev, timestamp: 'unavailable' }));
                  }}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-semibold text-amber-300 shrink-0"
                >
                  Clear
                </button>
              </div>
            </div>
          </div>

          {/* Model Weights Tuner */}
          <div className="pt-4 border-t border-slate-800 space-y-3">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 font-mono block">
              Configurable Criterion Weights (wᵢ)
            </span>
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs font-mono">
              <div className="p-2.5 rounded bg-slate-950 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">w_sev</span>
                <input
                  type="number"
                  step="0.05"
                  min="0"
                  max="1"
                  value={wSeverity}
                  onChange={(e) => setWSeverity(Number(e.target.value))}
                  className="w-full bg-transparent text-white font-bold focus:outline-none"
                />
              </div>
              <div className="p-2.5 rounded bg-slate-950 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">w_conf</span>
                <input
                  type="number"
                  step="0.05"
                  min="0"
                  max="1"
                  value={wConfidence}
                  onChange={(e) => setWConfidence(Number(e.target.value))}
                  className="w-full bg-transparent text-white font-bold focus:outline-none"
                />
              </div>
              <div className="p-2.5 rounded bg-slate-950 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">w_rel</span>
                <input
                  type="number"
                  step="0.05"
                  min="0"
                  max="1"
                  value={wReliability}
                  onChange={(e) => setWReliability(Number(e.target.value))}
                  className="w-full bg-transparent text-white font-bold focus:outline-none"
                />
              </div>
              <div className="p-2.5 rounded bg-slate-950 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">w_rec</span>
                <input
                  type="number"
                  step="0.05"
                  min="0"
                  max="1"
                  value={wRecency}
                  onChange={(e) => setWRecency(Number(e.target.value))}
                  className="w-full bg-transparent text-white font-bold focus:outline-none"
                />
              </div>
              <div className="p-2.5 rounded bg-slate-950 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">w_corr</span>
                <input
                  type="number"
                  step="0.05"
                  min="0"
                  max="1"
                  value={wCorrelation}
                  onChange={(e) => setWCorrelation(Number(e.target.value))}
                  className="w-full bg-transparent text-white font-bold focus:outline-none"
                />
              </div>
            </div>
          </div>
        </div>

        {/* Right Output: Score Gauge & Step-by-Step Mathematical Explanation (5 Columns) */}
        <div className="lg:col-span-5 space-y-5">
          {calculationResult && (
            <div className="rounded-xl bg-slate-900/60 border border-slate-800 p-6 space-y-6">
              <div className="text-center space-y-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 font-mono">
                  Computed Composite Risk Score
                </span>
                <div className="flex items-center justify-center">
                  <div className="relative flex items-center justify-center w-36 h-36 rounded-full border-4 border-slate-800 bg-slate-950">
                    <span className="text-4xl font-extrabold font-mono text-white tracking-tight">
                      {calculationResult.final_score.toFixed(1)}
                    </span>
                  </div>
                </div>
                <div>
                  <RiskBadge
                    score={calculationResult.final_score}
                    label={calculationResult.severity_label}
                    size="md"
                  />
                </div>
              </div>

              {(confidence === null || reputationScore === null || correlationStrength === null || mlAnomalyScore === null || (!lastReported && !createdAt)) && (
                <div className="p-3 rounded-lg bg-amber-950/40 border border-amber-700/60 text-[11px] font-mono text-amber-300 leading-relaxed">
                  Missing telemetry/ML/reputation metrics or observation timestamps are shown as <span className="font-bold">Unavailable</span> (not verified 0% and not assumed T=100). Preview uses 0 only for unavailable components until you supply an observation or estimate.
                </div>
              )}

              {/* Factors Matrix */}
              <div className="space-y-2 pt-2 border-t border-slate-800 text-xs font-mono">
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">Severity Component (S):</span>
                  <span className="text-white font-bold">
                    {calculationResult.base_severity.toFixed(1)} / 100
                    {reputationScore === null && <span className="ml-1.5 text-amber-400">(Rep. Unavailable)</span>}
                  </span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">Source Confidence (C):</span>
                  <span className="text-white font-bold">
                    {confidence === null ? (
                      <span className="text-amber-400">Unavailable (0.0 preview)</span>
                    ) : (
                      `${calculationResult.confidence.toFixed(1)} / 100`
                    )}
                  </span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">Source Reliability (R):</span>
                  <span className="text-white font-bold">{calculationResult.source_reliability.toFixed(1)} / 100</span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">Recency Decay Factor (T):</span>
                  <span className="text-white font-bold">
                    {!lastReported && !createdAt ? (
                      <span className="text-amber-400">Unavailable (0.0 preview)</span>
                    ) : (
                      `${calculationResult.recency_factor.toFixed(1)} / 100`
                    )}
                  </span>
                </div>
                <div className="flex justify-between py-1.5 border-b border-slate-800/60">
                  <span className="text-slate-400">Correlation Strength (K):</span>
                  <span className="text-cyan-400 font-bold">
                    {correlationStrength === null && mlAnomalyScore === null ? (
                      <span className="text-amber-400">Unavailable (0.0 preview)</span>
                    ) : (
                      <>
                        {calculationResult.correlation_factor.toFixed(1)} / 100
                        {(correlationStrength === null || mlAnomalyScore === null) && (
                          <span className="ml-1.5 text-amber-400">(Partial — missing input)</span>
                        )}
                      </>
                    )}
                  </span>
                </div>
              </div>

              {/* Transparent Explanation Notes */}
              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 font-mono mb-2 flex items-center gap-1.5">
                  <Info className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Explainability Breakdown</span>
                </h4>
                <div className="space-y-1.5 text-xs text-slate-300">
                  {calculationResult.explanation.map((item, i) => (
                    <div key={i} className="p-2 rounded bg-slate-950 border border-slate-800/80 leading-relaxed">
                      {item}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {calculationError && (
            <div className="rounded-xl bg-rose-950/30 border border-rose-900/60 p-6 space-y-3">
              <div className="flex items-center gap-2 text-rose-400 font-semibold text-sm">
                <AlertTriangle className="w-5 h-5 text-rose-400" />
                <span>Indicator Validation Error</span>
              </div>
              <p className="text-xs text-rose-200 font-mono leading-relaxed bg-slate-950 p-3 rounded border border-rose-950">
                {calculationError}
              </p>
              <p className="text-[11px] text-slate-400">
                Please enter a valid IPv4, IPv6, FQDN domain, HTTP/HTTPS URL, or cryptographic hash (MD5, SHA1, SHA256) matching the selected artifact type.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
