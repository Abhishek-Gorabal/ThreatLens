import React, { useState, useEffect, useRef, useCallback } from 'react';
import {
  ShieldAlert,
  Layers,
  Network,
  Activity,
  ArrowUpRight,
  TrendingUp,
  AlertTriangle,
  CheckCircle2,
  Database,
  RefreshCw,
  Globe,
  Radio,
  Zap
} from 'lucide-react';
import {
  AreaChart,
  Area,
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer
} from 'recharts';
import MetricCard from '../components/MetricCard';
import RiskBadge, { classifySeverity } from '../components/RiskBadge';
import SourceTag from '../components/SourceTag';
import { api, createTelemetryEventSource } from '../api/client';

const SEVERITY_COLORS = {
  CRITICAL: '#f43f5e',
  HIGH: '#f59e0b',
  MEDIUM: '#0ea5e9',
  LOW: '#10b981',
  INFORMATIONAL: '#64748b'
};

const POLLING_INTERVAL_MS = 10000;

export default function Dashboard({ setActiveTab }) {
  const [summary, setSummary] = useState(null);
  const [recentIOCs, setRecentIOCs] = useState([]);
  const [correlatedEvents, setCorrelatedEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [connectionStatus, setConnectionStatus] = useState('connecting'); // 'live' | 'reconnecting' | 'offline'
  const [syncing, setSyncing] = useState(false);
  const [syncFeedback, setSyncFeedback] = useState(null);

  const eventSourceRef = useRef(null);
  const pollIntervalRef = useRef(null);
  const debounceTimerRef = useRef(null);
  const seenEventsRef = useRef(new Set());

  const handleSyncFeeds = async () => {
    setSyncing(true);
    setSyncFeedback(null);
    try {
      const res = await api.syncFeeds();
      const status = res?.status || 'success';
      const count = res?.indicators_updated ?? 0;
      const inserted = res?.inserted_count;
      const updated = res?.updated_count;
      const skipped = res?.skipped_duplicates ?? 0;
      const failed = res?.failed_count ?? 0;
      const feeds = res?.feed_providers_queried?.length
        ? res.feed_providers_queried.join(', ')
        : 'none queried';
      const unreachable = res?.unreachable_providers?.length
        ? ` Unreachable: ${res.unreachable_providers.join(', ')}.`
        : '';
      const breakdown = (inserted !== undefined && updated !== undefined)
        ? ` (${inserted} inserted, ${updated} updated, ${skipped} skipped, ${failed} failed)`
        : '';

      if (status === 'failed') {
        setSyncFeedback({
          type: 'error',
          message: `Bulk sync failed: ${count} indicator(s) updated; queried: ${feeds}.${unreachable}`
        });
      } else if (status === 'partial_success') {
        setSyncFeedback({
          type: 'warning',
          message: `Partial bulk sync: ${count} indicator(s) synced${breakdown} from ${feeds}.${unreachable}`
        });
      } else if (status === 'no_eligible_providers') {
        setSyncFeedback({
          type: 'warning',
          message: 'No bulk-eligible CTI providers available for synchronization.'
        });
      } else {
        setSyncFeedback({
          type: 'success',
          message: `Bulk synchronization complete: ${count} indicator(s) synced${breakdown} from ${feeds}. On-demand lookups preserved.`
        });
      }
      await loadData();
    } catch (err) {
      setSyncFeedback({
        type: 'error',
        message: `Feed sync failed: ${err.message}`
      });
    } finally {
      setSyncing(false);
      setTimeout(() => setSyncFeedback(null), 8000);
    }
  };

  const loadData = useCallback(async () => {
    try {
      const [sumData, iocList, corrList] = await Promise.all([
        api.getIOCSummary(),
        api.getIOCs({ limit: 6 }),
        api.getCorrelatedEvents()
      ]);
      setSummary(sumData);
      setRecentIOCs(iocList);
      setCorrelatedEvents(corrList);
    } catch (err) {
      console.error("Dashboard data load error:", err);
    } finally {
      setLoading(false);
    }
  }, []);

  const scheduleDataRefresh = useCallback(() => {
    if (debounceTimerRef.current) {
      clearTimeout(debounceTimerRef.current);
    }
    debounceTimerRef.current = setTimeout(() => {
      loadData();
    }, 250);
  }, [loadData]);

  useEffect(() => {
    loadData();
    window.addEventListener('threatlens-refreshed', loadData);

    const startFallbackPolling = () => {
      if (!pollIntervalRef.current) {
        pollIntervalRef.current = setInterval(() => {
          loadData();
        }, POLLING_INTERVAL_MS);
      }
    };

    const stopFallbackPolling = () => {
      if (pollIntervalRef.current) {
        clearInterval(pollIntervalRef.current);
        pollIntervalRef.current = null;
      }
    };

    const cleanupSse = createTelemetryEventSource({
      onOpen: () => {
        setConnectionStatus('live');
        stopFallbackPolling();
      },
      onConnected: () => {
        setConnectionStatus('live');
        stopFallbackPolling();
      },
      onTelemetry: (e) => {
        try {
          const data = JSON.parse(e.data);
          const eventId = data.event_hash || `${data.type}-${data.timestamp || Date.now()}`;
          if (seenEventsRef.current.has(eventId)) {
            return;
          }
          seenEventsRef.current.add(eventId);
          if (seenEventsRef.current.size > 200) {
            const oldest = seenEventsRef.current.values().next().value;
            seenEventsRef.current.delete(oldest);
          }
          scheduleDataRefresh();
        } catch {
          scheduleDataRefresh();
        }
      },
      onError: () => {
        setConnectionStatus('reconnecting');
        startFallbackPolling();
      },
      onUnsupported: () => {
        setConnectionStatus('offline');
        startFallbackPolling();
      },
    });
    eventSourceRef.current = cleanupSse;

    return () => {
      window.removeEventListener('threatlens-refreshed', loadData);
      cleanupSse();
      eventSourceRef.current = null;
      if (debounceTimerRef.current) {
        clearTimeout(debounceTimerRef.current);
      }
      stopFallbackPolling();
    };
  }, [loadData, scheduleDataRefresh]);

  const severityPieData = summary
    ? Object.entries(summary.by_severity).map(([name, value]) => ({ name, value }))
    : [];

  const typeBarData = summary
    ? Object.entries(summary.by_type).map(([name, count]) => ({ name: name.toUpperCase(), count }))
    : [];

  return (
    <div className="space-y-6">
      {/* Top Banner */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-6 rounded-2xl bg-gradient-to-r from-slate-900 via-slate-900/90 to-cyan-950/40 border border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <span className="px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-cyan-950 text-cyan-400 border border-cyan-800">
              SOC COMMAND CENTER
            </span>
            {connectionStatus === 'live' && (
              <span className="flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-mono font-semibold bg-emerald-950/80 text-emerald-400 border border-emerald-800/80">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                LIVE SSE
              </span>
            )}
            {connectionStatus === 'reconnecting' && (
              <span className="flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-mono font-semibold bg-amber-950/80 text-amber-400 border border-amber-800/80">
                <span className="w-1.5 h-1.5 rounded-full bg-amber-400 animate-pulse" />
                RECONNECTING
              </span>
            )}
            {connectionStatus === 'offline' && (
              <span className="flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-mono font-semibold bg-slate-800 text-slate-300 border border-slate-700">
                <span className="w-1.5 h-1.5 rounded-full bg-slate-400" />
                POLLING FALLBACK (10s)
              </span>
            )}
            <span className="text-xs text-slate-400">SOC Threat Intelligence Center</span>
          </div>
          <h2 className="text-2xl font-bold text-white tracking-tight mt-1">
            Threat Intelligence & Correlation Platform
          </h2>
          <p className="text-sm text-slate-400 mt-1 max-w-2xl">
            Integrated multi-source intelligence feeds with curated fallbacks and historical pulses,
            cross-correlated against internal network telemetry logs with explainable risk scoring.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={handleSyncFeeds}
            disabled={syncing}
            className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-cyan-400 border border-slate-700 font-semibold text-xs transition-all disabled:opacity-60"
            title="Trigger immediate live intelligence collection cycle across configured providers"
          >
            <RefreshCw className={`w-4 h-4 ${syncing ? 'animate-spin' : ''}`} />
            <span>{syncing ? 'Syncing Feeds...' : 'Sync Feeds Now'}</span>
          </button>
          <button
            onClick={() => setActiveTab('evaluation')}
            className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition-all shadow-lg shadow-cyan-500/20"
          >
            <TrendingUp className="w-4 h-4" />
            <span>View Academic Benchmark (Obj 7)</span>
          </button>
        </div>
      </div>

      {syncFeedback && (
        <div className={`p-4 rounded-xl border text-xs flex items-center justify-between ${
          syncFeedback.type === 'success'
            ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-300'
            : syncFeedback.type === 'warning'
              ? 'bg-amber-950/60 border-amber-500/40 text-amber-300'
              : 'bg-rose-950/60 border-rose-500/40 text-rose-300'
        }`}>
          <div className="flex items-center gap-2">
            {syncFeedback.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
            ) : (
              <AlertTriangle className={`w-4 h-4 ${syncFeedback.type === 'warning' ? 'text-amber-400' : 'text-rose-400'}`} />
            )}
            <span>{syncFeedback.message}</span>
          </div>
          <button onClick={() => setSyncFeedback(null)} className="text-slate-400 hover:text-white font-mono text-[10px]">
            Dismiss
          </button>
        </div>
      )}

      {/* 4 Primary Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Total Ingested IOCs"
          value={summary?.total_iocs || 0}
          subtitle="Normalized across 3 CTI feeds"
          icon={Layers}
          color="cyan"
          change="+100% active"
        />
        <MetricCard
          title="Correlated Incidents"
          value={correlatedEvents?.length || 0}
          subtitle="Linked with local network telemetry"
          icon={Network}
          color="rose"
          change="Multi-vector"
        />
        <MetricCard
          title="Critical & High Threats"
          value={(summary?.by_severity?.CRITICAL || 0) + (summary?.by_severity?.HIGH || 0)}
          subtitle="Priority risk threshold >= 60.0"
          icon={ShieldAlert}
          color="amber"
          change="Action required"
        />
        <MetricCard
          title="CTI Ingestion Origin"
          value={
            summary?.origin_breakdown?.live_api > 0
              ? "Live API intelligence"
              : "Curated fallback"
          }
          subtitle={`${summary?.origin_breakdown?.live_api || 0} Live · ${summary?.origin_breakdown?.cached_feed || 0} Cached · ${summary?.origin_breakdown?.curated_fallback || 0} Curated`}
          icon={Database}
          color={summary?.origin_breakdown?.live_api > 0 ? "emerald" : "amber"}
          change={summary?.origin_breakdown?.live_api > 0 ? "Live API Verified" : "Fallback Loaded"}
        />
      </div>

      {/* Live Upstream Threat Intelligence Feeds Status Panel */}
      <div className="p-5 rounded-2xl bg-slate-900/70 border border-slate-800 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
          <div>
            <div className="flex items-center gap-2">
              <Globe className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-semibold text-white tracking-wide">
                Live External Threat Intelligence Providers (Phase 9)
              </h3>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Multi-source upstream intelligence collectors with encrypted vault credentials and fail-safe provenance tracking
            </p>
          </div>
          <div className="flex items-center gap-2 text-[11px] font-mono">
            <span className="flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-300">
              <Radio className="w-3 h-3 text-cyan-400" />
              CTI Engine: {summary?.is_collecting ? 'Collecting...' : 'Active (Hourly)'}
            </span>
            <span className="flex items-center gap-1 px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-slate-300">
              <Zap className="w-3 h-3 text-emerald-400" />
              SSE Transport: {connectionStatus.toUpperCase()}
            </span>
          </div>
        </div>

        {/* 5-Provider Status Grid */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          {[
            {
              id: 'feodotracker',
              name: 'Feodo Tracker',
              sub: 'abuse.ch Botnet C2 Feed',
              roleLabel: 'Bulk Feed Collector',
              authLabel: 'Public Live Feed',
              health: summary?.provider_health?.feodotracker
            },
            {
              id: 'abuseipdb',
              name: 'AbuseIPDB',
              sub: 'IP Reputation & Blacklist',
              roleLabel: 'On-Demand IOC Lookup',
              authLabel: 'Encrypted Vault Key',
              health: summary?.provider_health?.abuseipdb
            },
            {
              id: 'virustotal',
              name: 'VirusTotal',
              sub: 'Multi-Engine File & IP',
              roleLabel: 'On-Demand IOC Lookup',
              authLabel: 'Encrypted Vault Key',
              health: summary?.provider_health?.virustotal
            },
            {
              id: 'otx',
              name: 'AlienVault OTX',
              sub: 'Threat Pulses & IOCs',
              roleLabel: 'On-Demand IOC Lookup',
              authLabel: 'Encrypted Vault Key',
              health: summary?.provider_health?.otx
            },
            {
              id: 'urlhaus',
              name: 'URLhaus',
              sub: 'abuse.ch Malware URLs',
              roleLabel: summary?.provider_health?.urlhaus?.configured ? 'Bulk Feed Collector' : 'Curated Fallback',
              authLabel: summary?.provider_health?.urlhaus?.configured ? 'Encrypted Vault Key' : 'Auth Required (401)',
              health: summary?.provider_health?.urlhaus
            }
          ].map((prov) => {
            const h = prov.health;
            const display = h?.display_status || (prov.id === 'feodotracker' ? 'Bulk Feed' : 'On-Demand Lookup');
            const label = h?.status_label || 'configured';

            const isLiveActive = display === 'Live Active Feed';
            const isRateLimited = display === 'Rate Limited' || label === 'rate_limited';
            const isAccessRestricted = display === 'Access Restricted';
            const isUnreachable = Boolean(h?.has_network_error) || label === 'unreachable';
            const isAuthRequired = display === 'Auth Required' || label === 'auth_error' || label === 'not_configured';
            const isOnDemand = display === 'On-Demand Lookup';

            return (
              <div
                key={prov.id}
                className="p-3.5 rounded-xl bg-slate-950/60 border border-slate-800/80 flex flex-col justify-between space-y-2.5 hover:border-slate-700 transition-colors"
              >
                <div>
                  <div className="flex items-center justify-between gap-1">
                    <span className="text-xs font-bold text-white tracking-tight">{prov.name}</span>
                    {isLiveActive && (
                      <span className="flex items-center gap-1 px-1.5 py-0.5 rounded text-[9px] font-mono font-bold bg-emerald-950/90 text-emerald-400 border border-emerald-800/80">
                        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                        LIVE ACTIVE FEED
                      </span>
                    )}
                    {isRateLimited && (
                      <span className="px-1.5 py-0.5 rounded text-[9px] font-mono font-bold bg-amber-950/90 text-amber-400 border border-amber-800/80">
                        RATE LIMITED (429)
                      </span>
                    )}
                    {isAccessRestricted && (
                      <span className="px-1.5 py-0.5 rounded text-[9px] font-mono font-bold bg-rose-950/90 text-rose-400 border border-rose-800/80">
                        ACCESS RESTRICTED (403)
                      </span>
                    )}
                    {isAuthRequired && (
                      <span className="px-1.5 py-0.5 rounded text-[9px] font-mono font-semibold bg-slate-800 text-slate-400 border border-slate-700">
                        AUTH REQUIRED
                      </span>
                    )}
                    {isOnDemand && (
                      <span className="px-1.5 py-0.5 rounded text-[9px] font-mono font-semibold bg-cyan-950/90 text-cyan-400 border border-cyan-800/80">
                        ON-DEMAND LOOKUP
                      </span>
                    )}
                    {isUnreachable && !isAuthRequired && !isRateLimited && !isAccessRestricted && (
                      <span className="px-1.5 py-0.5 rounded text-[9px] font-mono font-bold bg-rose-950/90 text-rose-400 border border-rose-800/80">
                        UNREACHABLE
                      </span>
                    )}
                    {!isLiveActive && !isRateLimited && !isAccessRestricted && !isUnreachable && !isAuthRequired && !isOnDemand && (
                      <span className="px-1.5 py-0.5 rounded text-[9px] font-mono font-semibold bg-slate-800 text-slate-400 border border-slate-700">
                        {display.toUpperCase()}
                      </span>
                    )}
                  </div>
                  <p className="text-[10px] text-slate-400 mt-0.5">{prov.sub}</p>
                </div>

                <div className="pt-2 border-t border-slate-900 text-[10px] space-y-1 font-mono text-slate-400">
                  <div className="flex items-center justify-between">
                    <span>Role:</span>
                    <span className="text-cyan-400 text-[9px]">{prov.roleLabel}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span>Credentials:</span>
                    <span className="text-slate-300">{prov.authLabel}</span>
                  </div>
                  {prov.id === 'urlhaus' ? (
                    <>
                      <div className="flex items-center justify-between">
                        <span>Upstream Batch:</span>
                        <span className={`font-bold ${h?.has_network_error ? 'text-rose-400' : 'text-slate-200'}`} title="Recent valid indicators reported by the last successful upstream fetch">
                          {h?.has_network_error
                            ? 'Unreachable'
                            : h?.last_successful_fetch
                              ? `${h.fresh_indicators_retrieved ?? 0} fetched`
                              : 'Not fetched'}
                        </span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span>Ingestion Cap:</span>
                        <span className="text-cyan-400 font-mono">Max 50 / cycle</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span>Persisted in DB:</span>
                        <span className="text-emerald-400 font-bold font-mono">
                          {summary?.by_source?.['URLhaus (abuse.ch)'] ?? 0} active
                        </span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span>Duplicates:</span>
                        <span className="text-slate-500 font-mono">Deduplicated (skipped)</span>
                      </div>
                    </>
                  ) : prov.id === 'feodotracker' ? (
                    <>
                      <div className="flex items-center justify-between">
                        <span>Upstream Feed:</span>
                        <span className={`font-bold ${h?.has_network_error ? 'text-rose-400' : 'text-slate-200'}`}>
                          {h?.has_network_error
                            ? 'Unreachable'
                            : h?.last_successful_fetch
                              ? `${h.fresh_indicators_retrieved ?? 0} fetched`
                              : 'Not fetched'}
                        </span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span>Lookup Mode:</span>
                        <span className="text-amber-400 font-mono">Cache / Fallback</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span>Persisted in DB:</span>
                        <span className="text-emerald-400 font-bold font-mono">
                          {summary?.by_source?.['Feodo Tracker (abuse.ch)'] ?? 0} active
                        </span>
                      </div>
                    </>
                  ) : (
                    <>
                      <div className="flex items-center justify-between">
                        <span>Lookup Mode:</span>
                        <span className="font-bold text-cyan-400">On-Demand Only</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span>Persisted in DB:</span>
                        <span className="text-emerald-400 font-bold font-mono">
                          {summary?.by_source?.[prov.name] || summary?.by_source?.[prov.id === 'otx' ? 'AlienVault OTX' : prov.name] || 0} active
                        </span>
                      </div>
                    </>
                  )}
                  <div className="flex items-center justify-between">
                    <span>Last Fetch:</span>
                    <span
                      className={`truncate max-w-[90px] ${
                        h?.has_network_error ? 'text-rose-400' : h?.last_successful_fetch ? 'text-emerald-400' : 'text-slate-400'
                      }`}
                      title={h?.last_successful_fetch || (h?.has_network_error ? `Error: ${h.last_network_error || 'Unreachable'}` : 'No live fetch yet')}
                    >
                      {h?.has_network_error ? 'Unreachable' : h?.last_successful_fetch ? 'Live Synced' : 'No live fetch'}
                    </span>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Charts Section */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Severity Distribution */}
        <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800 flex flex-col justify-between">
          <div>
            <h3 className="text-sm font-semibold text-white tracking-wide">Threat Severity Breakdown</h3>
            <p className="text-xs text-slate-400 mt-0.5">Distribution of weighted risk classifications</p>
          </div>
          <div className="h-56 mt-4 flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={severityPieData}
                  cx="50%"
                  cy="50%"
                  innerRadius={55}
                  outerRadius={80}
                  paddingAngle={4}
                  dataKey="value"
                >
                  {severityPieData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={SEVERITY_COLORS[entry.name] || '#64748b'} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px' }}
                  itemStyle={{ color: '#e2e8f0', fontSize: '12px' }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-800 text-xs">
            {severityPieData.map((d) => (
              <div key={d.name} className="flex items-center gap-2">
                <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: SEVERITY_COLORS[d.name] }} />
                <span className="text-slate-400">{d.name}:</span>
                <span className="font-mono font-bold text-white ml-auto">{d.value}</span>
              </div>
            ))}
          </div>
        </div>

        {/* IOC Types Bar Chart */}
        <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800 lg:col-span-2 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-white tracking-wide">IOC Distribution by Artifact Type</h3>
              <p className="text-xs text-slate-400 mt-0.5">IP addresses, Domains, URLs, and Hashes</p>
            </div>
            <button
              onClick={() => setActiveTab('iocs')}
              className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-medium"
            >
              <span>Explore all</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="h-56 mt-4">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={typeBarData}>
                <XAxis dataKey="name" stroke="#64748b" fontSize={11} tickLine={false} />
                <YAxis stroke="#64748b" fontSize={11} tickLine={false} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px' }}
                  itemStyle={{ color: '#e2e8f0', fontSize: '12px' }}
                />
                <Bar dataKey="count" fill="#06b6d4" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="flex items-center justify-between pt-2 border-t border-slate-800 text-xs text-slate-400">
            <span>Unified schema normalization applied across all feeds</span>
            <span className="font-mono text-cyan-400">RFC 791 / RFC 1035 / FIPS 180-4 Compliant</span>
          </div>
        </div>
      </div>

      {/* Correlated Incidents Table */}
      <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800 min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-white tracking-wide">
              Active Correlated Security Incidents (Obj 3)
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Threat indicators cross-referenced against local network logs
            </p>
          </div>
          <button
            onClick={() => setActiveTab('correlation')}
            className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-medium shrink-0"
          >
            <span>Open Graph Inspector</span>
            <ArrowUpRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-left text-xs">
            <thead className="bg-slate-950/70 text-slate-400 border-b border-slate-800 font-mono uppercase text-[11px]">
              <tr>
                <th className="py-2.5 px-3 whitespace-nowrap">Incident ID</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Correlated Indicator</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Threat Category</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Local Events</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Affected Endpoints</th>
                <th className="py-2.5 px-3 whitespace-nowrap">Correlation Strength</th>
                <th className="py-2.5 px-3 text-right whitespace-nowrap">Risk Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 text-slate-300">
              {correlatedEvents.length === 0 ? (
                <tr>
                  <td colSpan="7" className="py-8 text-center text-slate-500">
                    No correlated incidents detected yet. Run correlation from the Correlation Matrix page.
                  </td>
                </tr>
              ) : (
                correlatedEvents.slice(0, 5).map((evt) => (
                  <tr key={evt.incident_id} className="hover:bg-slate-800/40 transition-colors">
                    <td className="py-3 px-3 font-mono font-semibold text-cyan-400">
                      <span>{evt.incident_id}</span>
                      {evt.is_simulated && (
                        <span className="ml-2 px-1.5 py-0.5 rounded text-[9px] font-mono font-semibold bg-amber-950/80 text-amber-400 border border-amber-800/60">
                          Synthetic sample
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-3 font-mono font-bold text-white max-w-xs truncate">{evt.ioc_value}</td>
                    <td className="py-3 px-3 text-slate-300">{evt.title.split('[')[1]?.replace(']', '') || 'Malicious Threat'}</td>
                    <td className="py-3 px-3 font-mono">
                      <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-amber-400 font-bold">
                        {evt.matched_events_count} logs
                      </span>
                    </td>
                    <td className="py-3 px-3 font-mono text-slate-400">
                      {evt.affected_hosts.slice(0, 2).join(', ')}
                      {evt.affected_hosts.length > 2 && ` +${evt.affected_hosts.length - 2}`}
                    </td>
                    <td className="py-3 px-3">
                      <div className="flex items-center gap-2">
                        <div className="w-20 bg-slate-800 rounded-full h-2 overflow-hidden">
                          <div
                            className="bg-cyan-500 h-full rounded-full"
                            style={{ width: `${evt.correlation_strength}%` }}
                          />
                        </div>
                        <span className="font-mono text-xs">{evt.correlation_strength.toFixed(0)}%</span>
                      </div>
                    </td>
                    <td className="py-3 px-3 text-right">
                      <RiskBadge score={evt.risk_score} label={evt.severity || classifySeverity(evt.risk_score)} />
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
