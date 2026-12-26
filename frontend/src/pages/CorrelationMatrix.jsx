import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Network,
  Play,
  Layers,
  Server,
  Shield,
  Activity,
  ArrowRight,
  Clock,
  Laptop
} from 'lucide-react';
import { api, createTelemetryEventSource } from '../api/client';
import RiskBadge, { classifySeverity } from '../components/RiskBadge';

export const isEventRelevantToCorrelation = (data) => {
  if (!data || typeof data !== 'object') return false;
  if (data.is_threat === true) return true;
  if (Array.isArray(data.incident_ids) && data.incident_ids.length > 0) return true;
  if (Array.isArray(data.matched_iocs) && data.matched_iocs.length > 0) return true;
  const relevantTypes = [
    'telemetry_ingested',
    'suricata_live_event',
    'telemetry_batch_ingested',
    'suricata_import_completed',
    'reconciler_processed'
  ];
  return relevantTypes.includes(data.type);
};

const getProvenanceBadgeInfo = (inc) => {
  const prov = inc.provenance || (
    inc.is_simulated
      ? 'Synthetic sample'
      : (inc.data_origin === 'live_capture' ? 'Live host connection metadata' : (inc.data_origin === 'imported_file' ? 'Imported file evidence' : 'PROVENANCE UNKNOWN'))
  );

  switch (prov) {
    case 'LIVE EVIDENCE':
    case 'Live host connection metadata':
      return {
        label: 'Live host connection metadata',
        badgeClass: 'bg-emerald-950/80 text-emerald-300 border border-emerald-500/50 shadow-sm shadow-emerald-500/10',
        dotClass: 'bg-emerald-400 animate-pulse'
      };
    case 'IMPORTED EVIDENCE':
    case 'Imported file evidence':
      return {
        label: 'Imported file evidence',
        badgeClass: 'bg-blue-950/80 text-blue-300 border border-blue-500/50 shadow-sm shadow-blue-500/10',
        dotClass: 'bg-blue-400'
      };
    case 'SIMULATED BASELINE':
    case 'Synthetic sample':
      return {
        label: 'Synthetic sample',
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

const parseUtcTimestamp = (value) => {
  if (value instanceof Date) return value;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return new Date(NaN);
    // Naive ISO-8601 strings from the backend represent UTC without a trailing 'Z'
    const hasTimezone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed);
    const isoLike = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?$/.test(trimmed);
    if (!hasTimezone && isoLike) {
      return new Date(`${trimmed.replace(' ', 'T')}Z`);
    }
    return new Date(trimmed);
  }
  return new Date(value);
};

export const formatEvidenceWindow = (start, end) => {
  if (!start || !end) return 'Observation Window: Unrecorded';
  try {
    const s = parseUtcTimestamp(start);
    const e = parseUtcTimestamp(end);
    if (isNaN(s.getTime()) || isNaN(e.getTime())) return 'Observation Window: Unrecorded';
    const formatUTC = (d) => {
      const year = d.getUTCFullYear();
      const month = String(d.getUTCMonth() + 1).padStart(2, '0');
      const day = String(d.getUTCDate()).padStart(2, '0');
      const hours = String(d.getUTCHours()).padStart(2, '0');
      const mins = String(d.getUTCMinutes()).padStart(2, '0');
      return `${year}-${month}-${day} ${hours}:${mins}`;
    };
    return `${formatUTC(s)} to ${formatUTC(e)} UTC`;
  } catch (err) {
    return 'Observation Window: Unrecorded';
  }
};

export default function CorrelationMatrix() {
  const [incidents, setIncidents] = useState([]);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [running, setRunning] = useState(false);
  const [loading, setLoading] = useState(true);
  const [connectionStatus, setConnectionStatus] = useState('connecting'); // 'live' | 'reconnecting' | 'offline'
  const [feedback, setFeedback] = useState(null);

  const eventSourceRef = useRef(null);
  const debounceTimerRef = useRef(null);
  const selectedIncidentRef = useRef(null);

  useEffect(() => {
    selectedIncidentRef.current = selectedIncident;
  }, [selectedIncident]);

  const loadCorrelations = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.getCorrelatedEvents();
      setIncidents(data);
      if (Array.isArray(data) && data.length > 0) {
        const currentSelected = selectedIncidentRef.current;
        if (currentSelected) {
          const matching = data.find((inc) => inc.incident_id === currentSelected.incident_id);
          if (matching) {
            setSelectedIncident(matching);
          } else {
            setSelectedIncident(data[0]);
          }
        } else {
          setSelectedIncident(data[0]);
        }
      } else {
        setSelectedIncident(null);
      }
    } catch (err) {
      console.error('Failed to load correlations:', err);
    } finally {
      setLoading(false);
    }
  }, []);

  const scheduleCorrelationRefresh = useCallback(() => {
    if (debounceTimerRef.current) {
      clearTimeout(debounceTimerRef.current);
    }
    debounceTimerRef.current = setTimeout(() => {
      loadCorrelations();
    }, 300);
  }, [loadCorrelations]);

  useEffect(() => {
    loadCorrelations();

    const cleanupSse = createTelemetryEventSource({
      onOpen: () => {
        setConnectionStatus('live');
      },
      onConnected: () => {
        setConnectionStatus('live');
      },
      onTelemetry: (e) => {
        try {
          const data = JSON.parse(e.data);
          if (isEventRelevantToCorrelation(data)) {
            scheduleCorrelationRefresh();
          }
        } catch {
          scheduleCorrelationRefresh();
        }
      },
      onError: () => {
        setConnectionStatus('reconnecting');
      },
      onUnsupported: () => {
        setConnectionStatus('offline');
      },
    });
    eventSourceRef.current = cleanupSse;

    return () => {
      cleanupSse();
      eventSourceRef.current = null;
      if (debounceTimerRef.current) {
        clearTimeout(debounceTimerRef.current);
      }
    };
  }, [loadCorrelations, scheduleCorrelationRefresh]);

  const handleRunCorrelation = async () => {
    setRunning(true);
    try {
      const results = await api.triggerCorrelation();
      setIncidents(results);
      if (results.length > 0) {
        setSelectedIncident(results[0]);
      }
      setFeedback(null);
    } catch (err) {
      setFeedback({ type: 'error', text: `Correlation error: ${err.message}` });
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      {feedback && (
        <div
          role="alert"
          className="p-3.5 rounded-xl bg-red-950/60 border border-red-500/40 text-xs text-red-300 flex items-center justify-between"
        >
          <span>{feedback.text}</span>
          <button onClick={() => setFeedback(null)} className="text-slate-400 hover:text-white font-mono text-[10px] ml-4">
            Dismiss
          </button>
        </div>
      )}
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight">Alert Correlation Engine (Obj 3)</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Cross-referencing threat indicators with local Zeek network logs and endpoint alerts
          </p>
        </div>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5 px-3 py-2 rounded-xl bg-slate-900 border border-slate-800 text-xs font-mono text-slate-300">
            <span className={`w-2 h-2 rounded-full ${
              connectionStatus === 'live' ? 'bg-emerald-400 animate-pulse' :
              connectionStatus === 'reconnecting' ? 'bg-amber-400 animate-pulse' : 'bg-slate-500'
            }`} />
            <span className="uppercase text-[10px] tracking-wider text-slate-400">
              SSE: {connectionStatus === 'live' ? 'LIVE' : connectionStatus === 'reconnecting' ? 'RECONNECTING' : 'OFFLINE'}
            </span>
          </div>

          <button
            onClick={handleRunCorrelation}
            disabled={running}
            className="flex items-center gap-2 px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition-all shadow-md shadow-cyan-500/20"
          >
            <Play className={`w-4 h-4 fill-current ${running ? 'animate-spin' : ''}`} />
            <span>{running ? 'Running Correlation...' : 'Run Correlation Analysis'}</span>
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Incident List */}
        <div className="lg:col-span-5 space-y-3">
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 font-mono px-1">
            Detected Correlation Incidents ({incidents.length})
          </div>
          <div className="space-y-3 max-h-[650px] overflow-y-auto pr-1">
            {incidents.length === 0 ? (
              <div className="p-8 text-center rounded-xl bg-slate-900/60 border border-slate-800 text-slate-500 text-xs">
                No correlation matches yet. Click "Run Correlation Analysis" above.
              </div>
            ) : (
              incidents.map((inc) => {
                const isSelected = selectedIncident?.incident_id === inc.incident_id;
                const provInfo = getProvenanceBadgeInfo(inc);
                return (
                  <div
                    key={inc.incident_id}
                    onClick={() => setSelectedIncident(inc)}
                    className={`p-4 rounded-xl border cursor-pointer transition-all ${
                      isSelected
                        ? 'bg-slate-900 border-cyan-500/60 ring-1 ring-cyan-500/20 shadow-lg'
                        : 'bg-slate-900/50 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-bold text-cyan-400">{inc.incident_id}</span>
                      <RiskBadge score={inc.risk_score} label={inc.severity || classifySeverity(inc.risk_score)} size="sm" />
                    </div>
                    <h4 className="text-sm font-semibold text-white mt-1.5 line-clamp-1">{inc.title}</h4>
                    <p className="text-xs font-mono text-slate-300 mt-1 truncate">{inc.ioc_value}</p>

                    {/* Provenance Badge */}
                    <div className="mt-2.5 flex items-center gap-2">
                      <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-mono font-bold tracking-wider ${provInfo.badgeClass}`}>
                        <span className={`w-1.5 h-1.5 rounded-full ${provInfo.dotClass}`} />
                        {provInfo.label}
                      </span>
                    </div>

                    <div className="mt-2.5 pt-2.5 border-t border-slate-800/80 space-y-1.5 text-[11px] font-mono text-slate-400">
                      <div className="flex items-center justify-between">
                        <span>{inc.matched_events_count} Telemetry Matches</span>
                        <span className="text-amber-400">{inc.affected_hosts?.length || 1} Endpoint(s)</span>
                      </div>
                      <div className="text-[10px] text-slate-500 flex items-center gap-1.5">
                        <Clock className="w-3 h-3 text-slate-500 shrink-0" />
                        <span className="truncate">{formatEvidenceWindow(inc.observed_time_window_start, inc.observed_time_window_end)}</span>
                      </div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Selected Incident Graph & Detailed Narrative */}
        <div className="lg:col-span-7 space-y-6">
          {selectedIncident ? (
            <>
              {/* Incident Header Card */}
              <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800 space-y-4">
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-2.5 flex-wrap">
                      <span className="text-xs font-mono font-semibold text-cyan-400">{selectedIncident.incident_id}</span>
                      {(() => {
                        const provInfo = getProvenanceBadgeInfo(selectedIncident);
                        return (
                          <span className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold tracking-wider ${provInfo.badgeClass}`}>
                            <span className={`w-2 h-2 rounded-full ${provInfo.dotClass}`} />
                            {provInfo.label}
                          </span>
                        );
                      })()}
                    </div>
                    <h3 className="text-base font-bold text-white mt-1.5">{selectedIncident.title}</h3>
                  </div>
                  <RiskBadge
                    score={selectedIncident.risk_score}
                    label={selectedIncident.severity || classifySeverity(selectedIncident.risk_score)}
                  />
                </div>

                {/* Evidence Observation Time Window Banner */}
                <div className="flex items-center gap-2 p-2.5 rounded-lg bg-slate-950/90 border border-slate-800 text-xs font-mono">
                  <Clock className="w-4 h-4 text-cyan-400 shrink-0" />
                  <span className="text-slate-400">Telemetry Evidence Window:</span>
                  <span className="text-cyan-300 font-bold">
                    {formatEvidenceWindow(selectedIncident.observed_time_window_start, selectedIncident.observed_time_window_end)}
                  </span>
                </div>

                <p className="text-xs text-slate-300 leading-relaxed p-3 rounded-lg bg-slate-950/80 border border-slate-800 font-sans">
                  {selectedIncident.explanation}
                </p>

                {/* Quantitative Correlation Breakdown */}
                <div className="grid grid-cols-3 gap-3 text-xs font-mono">
                  <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                    <span className="text-slate-500 text-[10px] uppercase block">Correlation Strength</span>
                    <span className="text-base font-bold text-cyan-400">{selectedIncident.correlation_strength.toFixed(1)}%</span>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                    <span className="text-slate-500 text-[10px] uppercase block">Matched Events</span>
                    <span className="text-base font-bold text-amber-400">{selectedIncident.matched_events_count}</span>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                    <span className="text-slate-500 text-[10px] uppercase block">Affected Endpoints</span>
                    <span className="text-base font-bold text-rose-400">{selectedIncident.affected_hosts.length}</span>
                  </div>
                </div>
              </div>

              {/* Multi-Vector Entity Graph Visualization */}
              <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800">
                <div className="flex items-center justify-between mb-4">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300 font-mono flex items-center gap-2">
                    <Network className="w-4 h-4 text-cyan-400" />
                    <span>Correlation Linkage Topology</span>
                  </h4>
                  <span className="text-[11px] text-slate-400 font-mono">Dynamic Node Graph</span>
                </div>

                {/* Graph Schematic Visualizer */}
                <div className="p-6 rounded-xl bg-slate-950 border border-slate-800/80 space-y-6">
                  {/* Central Node: The Threat IOC */}
                  <div className="flex justify-center">
                    <div className="px-4 py-2.5 rounded-xl bg-rose-950/80 border-2 border-rose-500 text-center shadow-lg shadow-rose-500/20 max-w-sm">
                      <span className="text-[10px] font-mono font-bold uppercase text-rose-400 block">External Threat Indicator</span>
                      <span className="font-mono font-bold text-sm text-white break-all">{selectedIncident.ioc_value}</span>
                    </div>
                  </div>

                  {/* Connective Line */}
                  <div className="flex justify-center">
                    <div className="w-0.5 h-6 bg-cyan-500/40"></div>
                  </div>

                  {/* Correlated Entities (Internal Hosts & Techniques) */}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    {/* Affected Internal Hosts */}
                    <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 space-y-2">
                      <span className="text-[11px] font-mono font-bold uppercase text-amber-400 flex items-center gap-1.5">
                        <Laptop className="w-3.5 h-3.5" />
                        <span>Affected / Contacted Endpoints ({selectedIncident.affected_hosts.length})</span>
                      </span>
                      <div className="space-y-1.5">
                        {selectedIncident.affected_hosts.map((host) => (
                          <div key={host} className="flex items-center justify-between px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 text-xs font-mono text-slate-300">
                            <span>{host}</span>
                            <span className="text-[10px] text-amber-400">Contacted</span>
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* MITRE ATT&CK Matrix Link */}
                    <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 space-y-2">
                      <span className="text-[11px] font-mono font-bold uppercase text-cyan-400 flex items-center gap-1.5">
                        <Shield className="w-3.5 h-3.5" />
                        <span>ATT&CK Techniques ({selectedIncident.mitre_techniques.length})</span>
                      </span>
                      <div className="space-y-1.5">
                        {selectedIncident.mitre_techniques.map((tech) => (
                          <div key={tech} className="px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 text-xs font-mono text-slate-300">
                            {tech}
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </>
          ) : (
            <div className="py-24 text-center rounded-xl bg-slate-900/60 border border-slate-800 text-slate-500 text-xs">
              Select an incident from the left to inspect correlation linkage and network topology.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
