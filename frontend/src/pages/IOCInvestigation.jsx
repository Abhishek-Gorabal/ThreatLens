import React, { useState, useEffect } from 'react';
import {
  Search,
  Filter,
  PlusCircle,
  ExternalLink,
  ShieldCheck,
  AlertOctagon,
  Globe,
  Tag,
  Crosshair,
  Sparkles
} from 'lucide-react';
import { api } from '../api/client';
import RiskBadge from '../components/RiskBadge';
import SourceTag from '../components/SourceTag';

export default function IOCInvestigation() {
  const [iocs, setIocs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [selectedIOC, setSelectedIOC] = useState(null);

  // Manual Enrichment Form State
  const [showSubmitModal, setShowSubmitModal] = useState(false);
  const [newIOCValue, setNewIOCValue] = useState('');
  const [newIOCType, setNewIOCType] = useState('ip');
  const [submitting, setSubmitting] = useState(false);
  const [forceRefresh, setForceRefresh] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const [modalError, setModalError] = useState('');

  const fetchIOCs = async () => {
    setLoading(true);
    try {
      const params = {};
      if (typeFilter) params.ioc_type = typeFilter;
      if (severityFilter) params.severity = severityFilter;
      if (search) params.search = search;
      const data = await api.getIOCs(params);
      setIocs(data);
      if (data.length > 0 && !selectedIOC) {
        setSelectedIOC(data[0]);
      }
    } catch (err) {
      console.error('Failed to load IOCs:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIOCs();
  }, [typeFilter, severityFilter]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    fetchIOCs();
  };

  const handleManualEnrich = async (e) => {
    e.preventDefault();
    if (!newIOCValue.trim()) return;
    setSubmitting(true);
    setModalError('');
    try {
      const enriched = await api.enrichIOC({
        value: newIOCValue.trim(),
        ioc_type: newIOCType,
        source: 'Analyst On-Demand',
        force_refresh: forceRefresh
      });
      setShowSubmitModal(false);
      setModalError('');
      setForceRefresh(false);
      setNewIOCValue('');
      setSelectedIOC(enriched);
      setFeedback({ type: 'success', text: `Enriched ${enriched.value} successfully.` });
      fetchIOCs();
    } catch (err) {
      const msg = `Enrichment failed: ${err.message}`;
      setModalError(msg);
      setFeedback(null);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      {feedback && !showSubmitModal && (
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
          <h2 className="text-xl font-bold text-white tracking-tight">IOC Intelligence & Enrichment (Obj 1 & 2)</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Normalized Indicators of Compromise cross-referenced with OTX, AbuseIPDB, and VirusTotal
          </p>
        </div>
        <button
          onClick={() => {
            setModalError('');
            setShowSubmitModal(true);
          }}
          className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition-all shadow-md shadow-cyan-500/20"
        >
          <PlusCircle className="w-4 h-4" />
          <span>Investigate / Enrich Indicator</span>
        </button>
      </div>

      {/* Search & Filter Bar */}
      <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 flex flex-wrap items-center justify-between gap-4">
        <form onSubmit={handleSearchSubmit} className="flex-1 min-w-[280px] relative">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search IP (194.26...), domain (c2...), hash, or tag..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
          />
        </form>

        <div className="flex items-center gap-3">
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-cyan-500"
          >
            <option value="">All IOC Types</option>
            <option value="ip">IPv4 / IPv6</option>
            <option value="domain">Domain</option>
            <option value="url">URL</option>
            <option value="sha256">SHA256 Hash</option>
          </select>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-cyan-500"
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </div>
      </div>

      {/* Main Split Layout: Left Table, Right Detail Drawer */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* IOC List */}
        <div className="lg:col-span-7 min-w-0 rounded-xl bg-slate-900/60 border border-slate-800 overflow-hidden">
          <div className="p-4 border-b border-slate-800 flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-slate-300 font-mono">
              TOTAL RECORD SET ({iocs.length})
            </span>
            <span className="text-[11px] text-slate-500 font-mono">Click row for full contextual enrichment</span>
          </div>
          <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
            <table className="w-full min-w-[640px] text-left text-xs">
              <thead className="bg-slate-950/80 text-slate-400 sticky top-0 font-mono text-[11px] uppercase border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-3 whitespace-nowrap">Type</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Indicator Value</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Source</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Confidence</th>
                  <th className="py-2.5 px-3 text-right whitespace-nowrap">Risk Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-300">
                {iocs.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-10 px-4 text-center text-xs text-slate-400">
                      {loading
                        ? 'Loading threat indicators...'
                        : 'No matching IOCs found. Try adjusting your search query or filters.'}
                    </td>
                  </tr>
                ) : iocs.map((ioc) => {
                  const isSelected = selectedIOC?.value === ioc.value;
                  return (
                    <tr
                      key={ioc.value}
                      onClick={() => setSelectedIOC(ioc)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-cyan-950/40 border-l-2 border-cyan-400' : 'hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="py-3 px-3">
                        <span className="px-1.5 py-0.5 rounded font-mono text-[10px] uppercase font-bold bg-slate-800 text-slate-300">
                          {ioc.ioc_type}
                        </span>
                      </td>
                      <td className="py-3 px-3 font-mono font-bold text-white max-w-xs truncate">
                        {ioc.value}
                      </td>
                      <td className="py-3 px-3">
                        <SourceTag source={ioc.source} isSimulated={ioc.is_simulated} dataOrigin={ioc.data_origin} />
                      </td>
                      <td className="py-3 px-3 font-mono">
                        {ioc.confidence !== null && ioc.confidence !== undefined && Number.isFinite(Number(ioc.confidence)) ? (
                          <span className="text-slate-300">{Number(ioc.confidence).toFixed(0)}%</span>
                        ) : (
                          <span className="text-amber-400">Unavailable</span>
                        )}
                      </td>
                      <td className="py-3 px-3 text-right">
                        <RiskBadge
                          score={ioc.risk?.final_score ?? ioc.confidence}
                          label={ioc.severity}
                          size="sm"
                        />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        {/* Selected IOC Detailed Investigation Card */}
        <div className="lg:col-span-5 rounded-xl bg-slate-900/60 border border-slate-800 p-5 space-y-5">
          {selectedIOC ? (
            <>
              <div>
                <div className="flex items-center justify-between">
                  <span className="px-2 py-0.5 rounded font-mono text-xs uppercase font-bold bg-cyan-950 text-cyan-400 border border-cyan-800">
                    {selectedIOC.ioc_type}
                  </span>
                  <RiskBadge
                    score={selectedIOC.risk?.final_score ?? selectedIOC.confidence}
                    label={selectedIOC.severity}
                  />
                </div>
                <h3 className="text-base font-bold font-mono text-white mt-2 break-all">
                  {selectedIOC.value}
                </h3>
                <p className="text-xs text-slate-400 mt-1">
                  Category: <span className="text-cyan-300 font-semibold">{selectedIOC.enrichment?.threat_category || 'Malicious'}</span>
                </p>
              </div>

              {/* Enrichment Metrics Grid */}
              <div className="grid grid-cols-2 gap-3 p-3.5 rounded-xl bg-slate-950/70 border border-slate-800/80 text-xs font-mono">
                <div>
                  <span className="text-slate-500 block text-[10px] uppercase">Reputation Score</span>
                  <span className="text-sm font-bold text-amber-400">
                    {selectedIOC.enrichment?.reputation_score != null
                      ? `${Number(selectedIOC.enrichment.reputation_score).toFixed(1)} / 100${Number(selectedIOC.enrichment.reputation_score) === 0 ? ' (Verified 0%)' : ''}`
                      : <span className="text-amber-300">Unavailable</span>}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[10px] uppercase">Origin Country</span>
                  <span className="text-sm font-bold text-white">
                    {selectedIOC.enrichment?.country || 'Unknown'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[10px] uppercase">Primary Collector</span>
                  <span className="text-sm font-bold text-cyan-400">{selectedIOC.source}</span>
                </div>
                <div>
                  <span className="text-slate-500 block text-[10px] uppercase">Data Provenance</span>
                  <span className={`text-sm font-bold ${
                    selectedIOC.data_origin === 'live_api' ? 'text-emerald-400' :
                    selectedIOC.data_origin === 'cached_feed' ? 'text-sky-400' :
                    selectedIOC.data_origin === 'curated_fallback' ? 'text-amber-400' :
                    selectedIOC.data_origin === 'live_capture' ? 'text-cyan-400' :
                    selectedIOC.data_origin === 'imported_file' ? 'text-blue-400' :
                    selectedIOC.is_simulated || selectedIOC.data_origin === 'synthetic' || selectedIOC.data_origin === 'synthetic_sample' ? 'text-purple-400' :
                    'text-slate-400'
                  }`}>
                    {
                      selectedIOC.data_origin === 'live_api' ? 'Live API intelligence' :
                      selectedIOC.data_origin === 'cached_feed' ? 'Disk cache' :
                      selectedIOC.data_origin === 'curated_fallback' ? 'Curated fallback' :
                      selectedIOC.data_origin === 'live_capture' ? 'Live host connection metadata' :
                      selectedIOC.data_origin === 'imported_file' ? 'Imported file evidence' :
                      selectedIOC.is_simulated || selectedIOC.data_origin === 'synthetic' || selectedIOC.data_origin === 'synthetic_sample' ? 'Synthetic sample' :
                      'Provenance unknown'
                    }
                  </span>
                </div>
              </div>

              {/* Malware Associations */}
              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 font-mono mb-2">
                  Malware & Campaign Associations
                </h4>
                <div className="flex flex-wrap gap-1.5">
                  {selectedIOC.enrichment?.malware_families?.length > 0 ? (
                    selectedIOC.enrichment.malware_families.map((f) => (
                      <span key={f} className="px-2 py-0.5 rounded text-xs bg-rose-950/80 text-rose-300 border border-rose-800 font-mono font-medium">
                        {f}
                      </span>
                    ))
                  ) : (
                    <span className="text-xs text-slate-500 italic">No direct signature alias tagged</span>
                  )}
                </div>
              </div>

              {/* MITRE ATT&CK Mappings */}
              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 font-mono mb-2">
                  Mapped MITRE ATT&CK Techniques (Obj 6)
                </h4>
                <div className="space-y-2">
                  {selectedIOC.mitre_mappings?.length > 0 ? (
                    selectedIOC.mitre_mappings.map((m, idx) => (
                      <div key={idx} className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-xs">
                        <div className="flex items-center justify-between font-mono">
                          <span className="text-cyan-400 font-bold">{m.technique_id}</span>
                          <span className="text-slate-400 text-[10px]">{m.tactic}</span>
                        </div>
                        <p className="font-semibold text-white mt-0.5">{m.technique}</p>
                        {m.description && <p className="text-[11px] text-slate-400 mt-1">{m.description}</p>}
                      </div>
                    ))
                  ) : (
                    <p className="text-xs text-slate-500">Mapping to standard C2 / Execution tactic.</p>
                  )}
                </div>
              </div>

              {/* Risk Explanations */}
              {selectedIOC.risk?.explanation && (
                <div>
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 font-mono mb-2">
                    Scoring Factor Explanations (Obj 5)
                  </h4>
                  <ul className="space-y-1.5 text-xs text-slate-300">
                    {selectedIOC.risk.explanation.map((exp, i) => (
                      <li key={i} className="flex items-start gap-2 p-1.5 rounded bg-slate-950/40 border border-slate-800/40">
                        <span className="text-cyan-400 font-mono">•</span>
                        <span>{exp}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </>
          ) : (
            <div className="py-20 text-center text-slate-500 text-xs">
              Select an indicator from the left to view comprehensive threat intelligence.
            </div>
          )}
        </div>
      </div>

      {/* Manual Enrichment Modal */}
      {showSubmitModal && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="enrich-modal-title"
            className="w-full max-w-md rounded-2xl bg-slate-900 border border-slate-800 p-6 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <h3 id="enrich-modal-title" className="text-base font-bold text-white flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-cyan-400" />
                <span>On-Demand IOC Enrichment</span>
              </h3>
              <button
                type="button"
                aria-label="Close enrichment dialog"
                onClick={() => setShowSubmitModal(false)}
                className="text-slate-400 hover:text-white text-xs font-mono"
              >
                ✕
              </button>
            </div>
            <form onSubmit={handleManualEnrich} className="space-y-4">
              {modalError && (
                <div
                  role="alert"
                  className="p-3 rounded-lg bg-red-950/70 border border-red-500/50 text-xs text-red-300 flex items-center justify-between gap-2"
                >
                  <span>{modalError}</span>
                  <button
                    type="button"
                    onClick={() => setModalError('')}
                    className="text-slate-400 hover:text-white font-mono text-[10px] shrink-0"
                  >
                    Dismiss
                  </button>
                </div>
              )}
              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1">
                  Indicator String (Defanged or Raw)
                </label>
                <input
                  type="text"
                  required
                  placeholder="e.g. 194.26.29.112 or evil-c2[.]com or hash"
                  value={newIOCValue}
                  onChange={(e) => setNewIOCValue(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-600 focus:outline-none focus:border-cyan-500 font-mono"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-400 mb-1">
                  Artifact Type
                </label>
                <select
                  value={newIOCType}
                  onChange={(e) => setNewIOCType(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-cyan-500"
                >
                  <option value="ip">IPv4 / IPv6 Address</option>
                  <option value="domain">Domain Name</option>
                  <option value="url">URL</option>
                  <option value="sha256">SHA256 Hash</option>
                  <option value="md5">MD5 Hash</option>
                </select>
              </div>

              <label className="flex items-center gap-2 text-xs text-slate-400 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={forceRefresh}
                  onChange={(e) => setForceRefresh(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-950 accent-cyan-500"
                />
                <span>Force refresh external CTI feeds (bypass 24h cache)</span>
              </label>

              <div className="pt-2 flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowSubmitModal(false)}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-300 text-xs font-medium hover:bg-slate-700"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="px-4 py-1.5 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 transition-all shadow-md shadow-cyan-500/20"
                >
                  {submitting ? 'Enriching...' : 'Submit & Correlate'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
