import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  Radio,
  Plus,
  Cpu,
  AlertTriangle,
  RefreshCw,
  Filter,
  CheckCircle,
  FileText,
  ShieldAlert,
  UploadCloud,
  Layers,
  Terminal,
  Activity,
  ShieldCheck,
  Play,
  Square
} from 'lucide-react';
import { api, createTelemetryEventSource } from '../api/client';
import { useAuth } from '../context/AuthContext';
import SuricataImportModal from '../components/SuricataImportModal';

export const normalizeIncomingTelemetry = (data) => {
  if (!data || typeof data !== 'object') return null;

  const eventId = data.event_hash || data.id || data._id ||
    `${data.type || 'telemetry'}-${data.src_ip || data.source_ip || ''}-${data.dst_ip || data.destination_ip || ''}-${data.timestamp || ''}`;

  if (
    data.type === 'telemetry_batch_ingested' ||
    data.type === 'suricata_import_completed' ||
    data.type === 'reconciler_processed'
  ) {
    return { isBatchEvent: true, eventId, raw: data };
  }

  const src_ip = data.src_ip || data.source_ip || '0.0.0.0';
  const dst_ip = data.dst_ip || data.destination_ip || '0.0.0.0';
  const dst_port = data.dst_port ?? data.destination_port ?? null;
  const src_port = data.src_port ?? data.source_port ?? null;
  const protocol = (data.protocol || data.proto || 'TCP').toUpperCase();
  const action = (data.action || (data.is_threat ? 'BLOCK' : 'ALLOW')).toUpperCase();
  const source_type = data.source_type || (data.type === 'suricata_live_event' ? 'suricata_eve' : 'live_windows_sensor');
  const is_simulated = data.is_simulated === true;
  const data_origin = data.data_origin || (data.type === 'suricata_live_event' ? 'imported_file' : (is_simulated ? 'synthetic_sample' : 'live_capture'));
  const timestamp = data.timestamp || new Date().toISOString();

  return {
    eventId,
    isBatchEvent: false,
    log: {
      event_hash: eventId,
      timestamp,
      source_type,
      src_ip,
      dst_ip,
      src_port,
      dst_port,
      protocol,
      action,
      data_origin,
      is_simulated,
      bytes_sent: Number(data.bytes_sent) || 0,
      bytes_received: Number(data.bytes_received) || 0,
      host_name: data.host_name || null,
      domain: data.domain || null,
      raw_message: data.raw_message || null
    }
  };
};

export const formatTelemetryTimestamp = (timestamp) => {
  if (!timestamp) return '—';
  try {
    const raw = typeof timestamp === 'object' && timestamp !== null && timestamp.$date
      ? timestamp.$date
      : timestamp;
    const d = new Date(raw);
    if (isNaN(d.getTime())) return '—';

    const year = d.getFullYear();
    const month = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    const hours = String(d.getHours()).padStart(2, '0');
    const minutes = String(d.getMinutes()).padStart(2, '0');
    const seconds = String(d.getSeconds()).padStart(2, '0');

    return `${year}-${month}-${day} ${hours}:${minutes}:${seconds}`;
  } catch (e) {
    return '—';
  }
};

export default function TelemetryLogs({ setActiveTab }) {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';

  const [logs, setLogs] = useState([]);
  const [anomalies, setAnomalies] = useState([]);
  const [loading, setLoading] = useState(true);
  const [injecting, setInjecting] = useState(false);
  const [actionFilter, setActionFilter] = useState('');
  const [detectingAnomalies, setDetectingAnomalies] = useState(false);
  const [sensorRunning, setSensorRunning] = useState(false);
  const [sensorStats, setSensorStats] = useState({ total_captured: 0, total_correlated: 0 });
  const [simulatingC2, setSimulatingC2] = useState(false);
  const [showSuricataModal, setShowSuricataModal] = useState(false);
  const [connectionStatus, setConnectionStatus] = useState('connecting'); // 'live' | 'reconnecting' | 'offline'
  const [feedback, setFeedback] = useState(null);

  const eventSourceRef = useRef(null);
  const seenEventsRef = useRef(new Set());
  const debounceTimerRef = useRef(null);

  // Continuous Suricata Collector state
  const [collectorRunning, setCollectorRunning] = useState(false);
  const [collectorStats, setCollectorStats] = useState({
    file_path: 'data/suricata/eve.json',
    file_exists: false,
    file_size_bytes: 0,
    last_offset: 0,
    total_processed: 0,
    total_correlated: 0,
    total_errors: 0,
    duplicates_skipped: 0,
    last_event_time: null
  });
  const [togglingCollector, setTogglingCollector] = useState(false);

  // AI Detector Model metadata state
  const [aiMetadata, setAiMetadata] = useState(null);

  const checkSensorStatus = async () => {
    try {
      const res = await api.getLiveSensorStatus();
      setSensorRunning(res.is_running);
      setSensorStats({ total_captured: res.total_captured, total_correlated: res.total_correlated });
    } catch (e) {
      // ignore in offline/preview
    }
  };

  const checkCollectorStatus = async () => {
    try {
      const res = await api.getSuricataCollectorStatus();
      setCollectorRunning(res.is_running);
      setCollectorStats(res);
    } catch (e) {
      // ignore
    }
  };

  const fetchAIMetadata = async () => {
    try {
      const res = await api.getAIDetectorStatus();
      setAiMetadata(res);
    } catch (e) {
      // ignore
    }
  };

  const toggleSuricataCollector = async () => {
    if (!isAdmin) {
      setFeedback({ type: 'error', text: "Access Denied: Administrator role is required to start or stop continuous Suricata monitoring." });
      return;
    }
    setTogglingCollector(true);
    try {
      if (collectorRunning) {
        await api.stopSuricataCollector();
      } else {
        await api.startSuricataCollector();
      }
      await checkCollectorStatus();
      await fetchLogs();
    } catch (err) {
      setFeedback({ type: 'error', text: `Collector operation failed: ${err.message}` });
    } finally {
      setTogglingCollector(false);
    }
  };

  const toggleLiveSensor = async () => {
    if (!isAdmin) {
      setFeedback({ type: 'error', text: "Access Denied: Administrator role is required to start or stop the live host sensor." });
      return;
    }
    try {
      if (sensorRunning) {
        await api.stopLiveSensor();
      } else {
        await api.startLiveSensor(3.0);
      }
      await checkSensorStatus();
      await fetchLogs();
    } catch (err) {
      setFeedback({ type: 'error', text: `Sensor operation failed: ${err.message}` });
    }
  };

  const handleSimulateLiveC2 = async () => {
    setSimulatingC2(true);
    try {
      const res = await api.simulateLiveC2Hit();
      setFeedback({
        type: 'success',
        text: `Live Probe Sent! Target C2: ${res.target_c2} (${res.malware}). ${res.correlation ? 'Correlated & Alert Triggered!' : 'Recorded in telemetry.'}`,
      });
      await fetchLogs();
    } catch (err) {
      setFeedback({ type: 'error', text: `Simulation failed: ${err.message}` });
    } finally {
      setSimulatingC2(false);
    }
  };

  const fetchLogs = useCallback(async () => {
    setLoading(true);
    try {
      const params = { limit: 50 };
      if (actionFilter) params.action = actionFilter;
      const data = await api.getTelemetryLogs(params);
      setLogs(data);
      if (Array.isArray(data)) {
        data.forEach((item) => {
          const id = item.event_hash || item.id || item._id;
          if (id) seenEventsRef.current.add(id);
        });
      }
    } catch (err) {
      console.error('Error fetching logs:', err);
    } finally {
      setLoading(false);
    }
  }, [actionFilter]);

  const handleIncomingTelemetryEvent = useCallback((eventData) => {
    const parsed = normalizeIncomingTelemetry(eventData);
    if (!parsed) return;

    if (parsed.isBatchEvent) {
      if (debounceTimerRef.current) clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = setTimeout(() => {
        fetchLogs();
      }, 300);
      return;
    }

    const { eventId, log } = parsed;
    if (seenEventsRef.current.has(eventId)) {
      return;
    }
    seenEventsRef.current.add(eventId);
    if (seenEventsRef.current.size > 500) {
      const oldest = seenEventsRef.current.values().next().value;
      seenEventsRef.current.delete(oldest);
    }

    if (actionFilter && log.action !== actionFilter) {
      return;
    }

    setLogs((prev) => {
      const filtered = prev.filter((item) => (item.event_hash || item.id || item._id) !== eventId);
      return [log, ...filtered].slice(0, 50);
    });
  }, [actionFilter, fetchLogs]);

  useEffect(() => {
    fetchLogs();
    checkSensorStatus();
    checkCollectorStatus();
    fetchAIMetadata();
    const interval = setInterval(() => {
      checkSensorStatus();
      checkCollectorStatus();
    }, 4000);
    return () => clearInterval(interval);
  }, [fetchLogs]);

  useEffect(() => {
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
          handleIncomingTelemetryEvent(data);
        } catch (err) {
          console.warn('Failed to parse incoming telemetry SSE payload:', err);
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
  }, [handleIncomingTelemetryEvent]);

  const handleInjectSimulated = async () => {
    setInjecting(true);
    try {
      await api.simulateTelemetry(30);
      await fetchLogs();
    } catch (err) {
      setFeedback({ type: 'error', text: `Simulation injection failed: ${err.message}` });
    } finally {
      setInjecting(false);
    }
  };

  const handleDetectAnomalies = async () => {
    setDetectingAnomalies(true);
    try {
      const res = await api.getAnomalies();
      setAnomalies(res.anomalies || []);
    } catch (err) {
      setFeedback({ type: 'error', text: `AI detection scan failed: ${err.message}` });
    } finally {
      setDetectingAnomalies(false);
    }
  };

  return (
    <div className="space-y-6">
      {feedback && (
        <div
          role="alert"
          className={`p-3.5 rounded-xl border text-xs flex items-center justify-between ${
            feedback.type === 'error'
              ? 'bg-red-950/60 border-red-500/40 text-red-300'
              : 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300'
          }`}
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
          <h2 className="text-xl font-bold text-white tracking-tight">Enterprise Network & Endpoint Telemetry</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Zeek connection/DNS logs, firewall alerts, and EDR process telemetry for local correlation
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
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
            onClick={toggleLiveSensor}
            disabled={!isAdmin}
            title={isAdmin ? (sensorRunning ? "Stop host network monitoring" : "Start host network monitoring") : "Administrator role required to control host sensor"}
            className={`flex items-center gap-2 px-3.5 py-2 rounded-xl font-semibold text-xs transition-all shadow-md ${
              sensorRunning
                ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/50 shadow-emerald-500/10'
                : 'bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700'
            } ${!isAdmin ? 'opacity-70 cursor-not-allowed' : ''}`}
          >
            <span className={`w-2 h-2 rounded-full ${sensorRunning ? 'bg-emerald-400 animate-pulse' : 'bg-slate-500'}`} />
            <span>{sensorRunning ? 'Live Sensor: ACTIVE' : 'Start Host Sensor'}</span>
            {!isAdmin && (
              <span className="text-[10px] text-amber-400/90 bg-amber-950/60 px-1.5 py-0.5 rounded border border-amber-500/30 font-mono">
                Admin Only
              </span>
            )}
          </button>
          <button
            onClick={() => setShowSuricataModal(true)}
            className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-300 border border-cyan-500/40 font-semibold text-xs transition-all shadow-md shadow-cyan-600/10"
            title="Import and correlate Suricata EVE JSON file"
          >
            <UploadCloud className="w-4 h-4 text-cyan-400" />
            <span>Import Suricata EVE</span>
          </button>
          <button
            onClick={handleSimulateLiveC2}
            disabled={simulatingC2}
            className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-rose-600/20 hover:bg-rose-600/30 text-rose-300 border border-rose-500/30 font-semibold text-xs transition-all shadow-md shadow-rose-600/10"
          >
            <AlertTriangle className="w-4 h-4 text-rose-400" />
            <span>{simulatingC2 ? 'Probing...' : 'Probe Live C2 Match'}</span>
          </button>
          <button
            onClick={handleDetectAnomalies}
            disabled={detectingAnomalies}
            className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white font-semibold text-xs transition-all shadow-md shadow-purple-600/20"
          >
            <Cpu className="w-4 h-4" />
            <span>{detectingAnomalies ? 'Evaluating...' : 'Run ML Anomaly Scan'}</span>
          </button>
          <button
            onClick={handleInjectSimulated}
            disabled={injecting}
            className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition-all shadow-md shadow-cyan-500/20"
          >
            <Plus className="w-4 h-4" />
            <span>{injecting ? 'Injecting...' : 'Inject Telemetry Stream'}</span>
          </button>
        </div>
      </div>

      {/* Real-World SOC Operations: Continuous Suricata Monitor & Evidence-Grounded AI Engine */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Continuous Suricata EVE Monitor Card */}
        <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 space-y-3 min-w-0 overflow-hidden">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-2.5 min-w-0 flex-1">
              <div className="p-2 rounded-lg bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 shrink-0">
                <Activity className="w-4 h-4" />
              </div>
              <div className="min-w-0 flex-1">
                <div className="text-sm font-bold text-white flex flex-wrap items-center gap-2">
                  <span>Continuous Suricata EVE Monitor</span>
                  <span className={`px-2 py-0.5 rounded-full text-[10px] font-mono font-bold flex items-center gap-1.5 whitespace-nowrap ${
                    collectorRunning
                      ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                      : 'bg-slate-800 text-slate-400 border border-slate-700'
                  }`}>
                    <span className={`w-1.5 h-1.5 rounded-full ${collectorRunning ? 'bg-emerald-400 animate-pulse' : 'bg-slate-500'}`} />
                    {collectorRunning ? 'ACTIVE (Tailing)' : 'IDLE (Stopped)'}
                  </span>
                </div>
                <div className="text-[11px] text-slate-400 font-mono truncate mt-0.5">
                  Path: {collectorStats.file_path || 'data/suricata/eve.json'}
                </div>
              </div>
            </div>

            <button
              onClick={toggleSuricataCollector}
              disabled={!isAdmin || togglingCollector}
              title={isAdmin ? (collectorRunning ? "Stop Suricata Continuous Monitoring" : "Start Suricata Continuous Monitoring") : "Administrator role required"}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition-all shadow-sm shrink-0 whitespace-nowrap ${
                collectorRunning
                  ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40 hover:bg-rose-500/30'
                  : 'bg-emerald-600 hover:bg-emerald-500 text-white shadow-emerald-600/20'
              } ${!isAdmin ? 'opacity-60 cursor-not-allowed' : ''}`}
            >
              {collectorRunning ? <Square className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
              <span>{togglingCollector ? 'Updating...' : collectorRunning ? 'Stop Collector' : 'Start Collector'}</span>
              {!isAdmin && (
                <span className="text-[9px] bg-slate-900/80 px-1 py-0.2 rounded border border-amber-500/30 text-amber-400">
                  Admin
                </span>
              )}
            </button>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-center font-mono">
            <div className="p-2 rounded bg-slate-950/70 border border-slate-800/80">
              <div className="text-[10px] text-slate-400 uppercase">Processed</div>
              <div className="text-xs font-bold text-white mt-0.5">{collectorStats.total_processed}</div>
            </div>
            <div className="p-2 rounded bg-slate-950/70 border border-slate-800/80">
              <div className="text-[10px] text-slate-400 uppercase">Correlated</div>
              <div className="text-xs font-bold text-purple-400 mt-0.5">{collectorStats.total_correlated}</div>
            </div>
            <div className="p-2 rounded bg-slate-950/70 border border-slate-800/80">
              <div className="text-[10px] text-slate-400 uppercase">Byte Offset</div>
              <div className="text-xs font-bold text-cyan-400 mt-0.5">{collectorStats.last_offset}</div>
            </div>
            <div className="p-2 rounded bg-slate-950/70 border border-slate-800/80">
              <div className="text-[10px] text-slate-400 uppercase">Errors</div>
              <div className="text-xs font-bold text-slate-400 mt-0.5">{collectorStats.total_errors}</div>
            </div>
          </div>
        </div>

        {/* AI-Assisted Threat Detection Engine Card */}
        <div className="p-4 rounded-xl bg-slate-900/80 border border-slate-800 space-y-3 min-w-0 overflow-hidden">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-2.5 min-w-0 flex-1">
              <div className="p-2 rounded-lg bg-purple-500/10 text-purple-400 border border-purple-500/20 shrink-0">
                <Cpu className="w-4 h-4" />
              </div>
              <div className="min-w-0 flex-1">
                <div className="text-sm font-bold text-white flex flex-wrap items-center gap-2">
                  <span>Evidence-Grounded AI Detection Engine</span>
                  <span className="px-2 py-0.5 rounded-full text-[10px] font-mono font-bold bg-purple-950 text-purple-300 border border-purple-800 whitespace-nowrap">
                    RF + Isolation Forest v2.0
                  </span>
                </div>
                <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                  {aiMetadata?.metrics ? (
                    <span>Macro F1: <strong className="text-emerald-400 font-bold">{(aiMetadata.metrics.macro_f1 * 100).toFixed(1)}%</strong> | Benign FPR: <strong className="text-cyan-400 font-bold">{(aiMetadata.metrics.benign_fpr * 100).toFixed(2)}%</strong></span>
                  ) : (
                    <span>15 Telemetry Features | Multi-Class Threat Taxonomy</span>
                  )}
                </div>
              </div>
            </div>

            <button
              onClick={handleDetectAnomalies}
              disabled={detectingAnomalies}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold transition-all shadow-sm shadow-purple-600/20 shrink-0 whitespace-nowrap"
            >
              <Cpu className="w-3.5 h-3.5" />
              <span>{detectingAnomalies ? 'Evaluating...' : 'Run AI Scan'}</span>
            </button>
          </div>

          <div className="flex flex-wrap gap-1.5 font-mono text-[10px]">
            {['PORT_SCAN', 'C2_BEACON', 'BRUTE_FORCE', 'DATA_EXFILTRATION', 'BENIGN'].map((cls) => (
              <span
                key={cls}
                className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-400"
              >
                {cls}
              </span>
            ))}
          </div>
        </div>
      </div>

      {/* AI Threat Detections Banner */}
      {anomalies.length > 0 && (
        <div className="p-4 rounded-xl bg-purple-950/40 border border-purple-500/40 space-y-3">
          <div className="flex items-center justify-between text-xs font-semibold text-purple-300">
            <span className="flex items-center gap-2 font-mono">
              <ShieldAlert className="w-4 h-4 text-purple-400" />
              <span>AI Threat Detection Engine Flagged {anomalies.length} Suspicious Telemetry Event(s)</span>
            </span>
            <button
              onClick={() => setAnomalies([])}
              className="text-slate-400 hover:text-white font-mono text-[10px] underline"
            >
              Dismiss
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
            {anomalies.slice(0, 6).map((a, i) => (
              <div key={i} className="p-3 rounded-xl bg-slate-950 border border-slate-800 font-mono text-slate-300 space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-white font-bold">{a.src_ip} ➔ {a.dst_ip}</span>
                  <div className="flex items-center gap-1.5">
                    {a.category && (
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                        a.category === 'C2_BEACON'
                          ? 'bg-rose-950 text-rose-300 border border-rose-800'
                          : a.category === 'DATA_EXFILTRATION'
                          ? 'bg-amber-950 text-amber-300 border border-amber-800'
                          : a.category === 'PORT_SCAN'
                          ? 'bg-blue-950 text-blue-300 border border-blue-800'
                          : a.category === 'BRUTE_FORCE'
                          ? 'bg-orange-950 text-orange-300 border border-orange-800'
                          : 'bg-purple-950 text-purple-300 border border-purple-800'
                      }`}>
                        {a.category}
                      </span>
                    )}
                    <span className="text-cyan-400 text-[10px]">
                      Conf: {a.confidence || a.anomaly_score}%
                    </span>
                  </div>
                </div>
                {a.reasons && (
                  <div className="flex flex-wrap gap-1 pt-1">
                    {a.reasons.map((r, rIdx) => (
                      <span
                        key={rIdx}
                        className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] text-slate-400"
                      >
                        {r}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Filter Bar */}
      <div className="p-3.5 rounded-xl bg-slate-900/60 border border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 font-mono">
            Filter Log Action:
          </span>
          <div className="flex items-center gap-1.5">
            {['', 'ALLOW', 'ALERT', 'BLOCK'].map((act) => (
              <button
                key={act}
                onClick={() => setActionFilter(act)}
                className={`px-2.5 py-1 rounded text-xs font-mono font-medium transition-all ${
                  actionFilter === act
                    ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/40'
                    : 'bg-slate-950 text-slate-400 border border-slate-800 hover:text-slate-200'
                }`}
              >
                {act || 'ALL'}
              </button>
            ))}
          </div>
        </div>

        <span className="text-[11px] text-slate-500 font-mono">
          Showing past 50 recorded telemetry events
        </span>
      </div>

      {/* Telemetry Table */}
      <div className="rounded-xl bg-slate-900/60 border border-slate-800 overflow-hidden min-w-0">
        <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
          <table className="w-full min-w-[820px] text-left text-xs font-mono">
            <thead className="bg-slate-950 text-slate-400 sticky top-0 uppercase text-[11px] border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-3 whitespace-nowrap">Timestamp</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Collector Type</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Source Endpoint</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Destination</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Action</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Data / Protocol</th>
                <th className="py-2.5 px-3 text-right whitespace-nowrap">Data Nature</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-300">
              {logs.map((log, i) => (
                <tr key={log.event_hash || log.id || log._id || i} className="hover:bg-slate-800/40 transition-colors">
                  <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">
                    {formatTelemetryTimestamp(log.timestamp)}
                  </td>
                  <td className="py-2.5 px-3 text-cyan-400 font-semibold">{log.source_type}</td>
                  <td className="py-2.5 px-3">
                    <span className="text-white font-bold">{log.src_ip}</span>
                    {log.host_name && (
                      <span className="block text-[10px] text-slate-400 font-sans">{log.host_name}</span>
                    )}
                  </td>
                  <td className="py-2.5 px-3 text-white">
                    {log.dst_ip}
                    {log.dst_port && `:${log.dst_port}`}
                    {log.domain && (
                      <span className="block text-[10px] text-cyan-400 truncate max-w-[180px]">
                        {log.domain}
                      </span>
                    )}
                  </td>
                  <td className="py-2.5 px-3">
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                        log.action === 'BLOCK'
                          ? 'bg-rose-950 text-rose-300 border border-rose-800'
                          : log.action === 'ALERT'
                          ? 'bg-amber-950 text-amber-300 border border-amber-800'
                          : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                      }`}
                    >
                      {log.action}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 text-slate-400">
                    {log.protocol} | {((Number(log.bytes_sent) || 0) + (Number(log.bytes_received) || 0)).toLocaleString()} B
                  </td>
                  <td className="py-2.5 px-3 text-right">
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] uppercase font-bold ${
                        log.data_origin === 'imported_file'
                          ? 'bg-blue-950 text-blue-300 border border-blue-800'
                          : log.data_origin === 'live_capture'
                          ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                          : 'bg-violet-950 text-violet-300 border border-violet-800'
                      }`}
                    >
                      {log.data_origin === 'imported_file'
                        ? 'Imported file evidence'
                        : log.data_origin === 'live_capture'
                        ? 'Live host connection metadata'
                        : 'Synthetic sample'}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Suricata Ingestion Modal */}
      <SuricataImportModal
        isOpen={showSuricataModal}
        onClose={() => setShowSuricataModal(false)}
        onImportSuccess={() => fetchLogs()}
        setActiveTab={setActiveTab}
      />
    </div>
  );
}
