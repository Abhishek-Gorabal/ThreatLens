import React, { useState, useEffect } from 'react';
import {
  Settings,
  Key,
  Database,
  RefreshCw,
  CheckCircle,
  AlertTriangle,
  Lock,
  RotateCcw,
  ShieldAlert
} from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../context/AuthContext';

export default function SettingsPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [status, setStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [otxKey, setOtxKey] = useState('');
  const [abuseKey, setAbuseKey] = useState('');
  const [vtKey, setVtKey] = useState('');
  const [urlhausKey, setUrlhausKey] = useState('');
  const [savingKeys, setSavingKeys] = useState(false);
  const [deletingProvider, setDeletingProvider] = useState(null);
  const [schedulerStatus, setSchedulerStatus] = useState(null);
  const [syncHistory, setSyncHistory] = useState([]);
  const [refreshingHistory, setRefreshingHistory] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [confirmingReset, setConfirmingReset] = useState(false);
  const [notification, setNotification] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  const loadStatus = async () => {
    try {
      const [data, sched, history] = await Promise.all([
        api.getSystemStatus(),
        api.getSchedulerStatus().catch(() => null),
        api.getSyncHistory(10).catch(() => []),
      ]);
      setStatus(data);
      setSchedulerStatus(sched);
      setSyncHistory(Array.isArray(history) ? history : []);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
      setRefreshingHistory(false);
    }
  };

  useEffect(() => {
    loadStatus();
    window.addEventListener('threatlens-refreshed', loadStatus);
    return () => window.removeEventListener('threatlens-refreshed', loadStatus);
  }, []);

  const handleDeleteKey = async (providerId, label) => {
    setDeletingProvider(providerId);
    setErrorMsg('');
    try {
      await api.deleteApiKey(providerId);
      setNotification(`${label} key removed from encrypted vault.`);
      await loadStatus();
    } catch (err) {
      setErrorMsg(`Failed to delete ${label} key: ${err.message}`);
    } finally {
      setDeletingProvider(null);
    }
  };

  const handleSaveKeys = async (e) => {
    e.preventDefault();
    setSavingKeys(true);
    try {
      await api.updateApiKeys({
        otx_key: otxKey,
        abuseipdb_key: abuseKey,
        virustotal_key: vtKey,
        urlhaus_auth_key: urlhausKey
      });
      setNotification('API Keys updated successfully for current session.');
      setErrorMsg('');
      setOtxKey('');
      setAbuseKey('');
      setVtKey('');
      setUrlhausKey('');
      await loadStatus();
    } catch (err) {
      setErrorMsg(`Failed to save keys: ${err.message}`);
    } finally {
      setSavingKeys(false);
    }
  };

  const handleResetDemoDb = async () => {
    setResetting(true);
    try {
      await api.resetDemoDb();
      setConfirmingReset(false);
      setNotification('Demo database re-seeded successfully.');
      setErrorMsg('');
      await loadStatus();
      window.dispatchEvent(new Event('threatlens-refreshed'));
    } catch (err) {
      setErrorMsg(`Reset failed: ${err.message}`);
    } finally {
      setResetting(false);
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      {/* Header */}
      <div>
        <h2 className="text-xl font-bold text-white tracking-tight">System Settings & CTI Integration</h2>
        <p className="text-xs text-slate-400 mt-0.5">
          API key management, database connectivity, and demonstration environment controls
        </p>
      </div>

      {errorMsg && (
        <div role="alert" className="p-3.5 rounded-xl bg-red-950/60 border border-red-500/40 text-xs text-red-300 flex items-center justify-between">
          <span>{errorMsg}</span>
          <button onClick={() => setErrorMsg('')} className="text-slate-400 hover:text-white font-mono text-[10px]">
            Dismiss
          </button>
        </div>
      )}

      {notification && (
        <div className="p-3.5 rounded-xl bg-emerald-950/60 border border-emerald-500/40 text-xs text-emerald-300 flex items-center justify-between">
          <span>{notification}</span>
          <button onClick={() => setNotification('')} className="text-slate-400 hover:text-white font-mono text-[10px]">
            Dismiss
          </button>
        </div>
      )}

      {!isAdmin && (
        <div className="p-3.5 rounded-xl bg-amber-950/40 border border-amber-800/60 text-xs text-amber-300 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0 text-amber-400" />
          <span>
            You are signed in as <strong>{user?.username}</strong> ({user?.role?.toUpperCase()}). Updating API keys and resetting the demo database requires <strong>SOC Administrator</strong> permissions.
          </span>
        </div>
      )}

      {/* System Diagnostic Status */}
      <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800 space-y-4">
        <h3 className="text-sm font-semibold text-white flex items-center gap-2">
          <Database className="w-4 h-4 text-cyan-400" />
          <span>System Diagnostics & Health</span>
        </h3>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono">
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] text-slate-500 uppercase block">Database Engine</span>
            <span className="text-emerald-400 font-bold text-sm">{status?.database_mode || 'Connecting...'}</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] text-slate-500 uppercase block">Offline / Demo Mode</span>
            <span className="text-cyan-400 font-bold text-sm">
              {status?.offline_demo_mode ? 'Enabled (Resilient)' : 'Disabled'}
            </span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] text-slate-500 uppercase block">Total Stored Records</span>
            <span className="text-white font-bold text-sm">
              {(status?.total_iocs_stored || 0) + (status?.total_telemetry_logs_stored || 0)} docs
            </span>
          </div>
        </div>
      </div>

      {/* CTI API Key Configuration */}
      <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Key className="w-4 h-4 text-cyan-400" />
            <span>External CTI API Key Vault</span>
          </h3>
          <p className="text-xs text-slate-400 mt-1">
            Keys are persisted in an encrypted local vault (Fernet + Windows DPAPI outside OneDrive) and always masked in API responses.
          </p>
          <p className="text-[10px] font-mono text-slate-500 mt-1">
            Vault persistence: {status?.is_vault_persistent ? 'Encrypted Vault Active' : 'Environment / Not Yet Created'}
          </p>
        </div>

        {/* Current Configured Status */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 text-xs font-mono">
          {[
            { id: 'otx', label: 'AlienVault OTX Key', value: status?.cti_api_keys?.AlienVault_OTX, hasKey: schedulerStatus?.has_live_keys?.otx },
            { id: 'abuseipdb', label: 'AbuseIPDB Key', value: status?.cti_api_keys?.AbuseIPDB, hasKey: schedulerStatus?.has_live_keys?.abuseipdb },
            { id: 'virustotal', label: 'VirusTotal v3 Key', value: status?.cti_api_keys?.VirusTotal, hasKey: schedulerStatus?.has_live_keys?.virustotal },
            { id: 'urlhaus', label: 'URLhaus Auth-Key', value: status?.cti_api_keys?.URLhaus, hasKey: schedulerStatus?.has_live_keys?.urlhaus },
          ].map((entry) => (
            <div key={entry.id} className="p-2.5 rounded bg-slate-950 border border-slate-800 min-w-0 overflow-hidden space-y-1">
              <div className="flex items-center justify-between gap-1">
                <span className="text-[10px] text-slate-500 block truncate">{entry.label}</span>
                {isAdmin && entry.hasKey && (
                  <button
                    type="button"
                    disabled={deletingProvider === entry.id}
                    onClick={() => handleDeleteKey(entry.id, entry.label)}
                    className="text-[9px] text-rose-400 hover:text-rose-300 disabled:opacity-50 shrink-0"
                    title={`Delete ${entry.label}`}
                  >
                    {deletingProvider === entry.id ? 'Removing...' : 'Remove'}
                  </button>
                )}
              </div>
              <span className="text-slate-300 font-semibold block truncate" title={entry.value || 'Not Set'}>
                {entry.value || 'Not Set'}
              </span>
            </div>
          ))}
        </div>

        {/* Update Form */}
        <form onSubmit={handleSaveKeys} className="space-y-3 pt-2 border-t border-slate-800">
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">
              AlienVault OTX API Key
            </label>
            <input
              type="password"
              placeholder="Paste new OTX API key (optional)"
              value={otxKey}
              disabled={!isAdmin}
              onChange={(e) => setOtxKey(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-600 focus:outline-none focus:border-cyan-500 font-mono disabled:opacity-50 disabled:cursor-not-allowed"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">
              AbuseIPDB API Key
            </label>
            <input
              type="password"
              placeholder="Paste new AbuseIPDB API key (optional)"
              value={abuseKey}
              disabled={!isAdmin}
              onChange={(e) => setAbuseKey(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-600 focus:outline-none focus:border-cyan-500 font-mono disabled:opacity-50 disabled:cursor-not-allowed"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">
              VirusTotal v3 API Key
            </label>
            <input
              type="password"
              placeholder="Paste new VirusTotal API key (optional)"
              value={vtKey}
              disabled={!isAdmin}
              onChange={(e) => setVtKey(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-600 focus:outline-none focus:border-cyan-500 font-mono disabled:opacity-50 disabled:cursor-not-allowed"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">
              URLhaus Auth-Key (abuse.ch)
            </label>
            <input
              type="password"
              placeholder="Paste new URLhaus Auth-Key (optional)"
              value={urlhausKey}
              disabled={!isAdmin}
              onChange={(e) => setUrlhausKey(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-white placeholder-slate-600 focus:outline-none focus:border-cyan-500 font-mono disabled:opacity-50 disabled:cursor-not-allowed"
            />
            <p className="text-[10px] text-slate-500 mt-1">
              Personal Auth-Key from auth.abuse.ch. Enables live malware URL feed sync & indicator lookups.
            </p>
          </div>

          <div className="pt-2 flex items-center gap-3">
            <button
              type="submit"
              disabled={savingKeys || !isAdmin}
              className={`px-4 py-2 rounded-xl font-semibold text-xs transition-all shadow-md ${
                isAdmin
                  ? 'bg-cyan-500 hover:bg-cyan-400 text-slate-950 shadow-cyan-500/20'
                  : 'bg-slate-800 text-slate-500 cursor-not-allowed border border-slate-700'
              }`}
            >
              {savingKeys ? 'Updating Keys...' : isAdmin ? 'Save API Keys' : 'Save API Keys (Admin Only)'}
            </button>
            {!isAdmin && (
              <span className="text-[11px] text-amber-400/80 font-mono">Sign in as admin to modify keys</span>
            )}
          </div>
        </form>
      </div>

      {/* CTI Collection History Card */}
      <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <RefreshCw className={`w-4 h-4 text-cyan-400 ${refreshingHistory ? 'animate-spin' : ''}`} />
              <span>Recent CTI Collection History</span>
            </h3>
            {schedulerStatus && (
              <p className="text-[10px] font-mono text-slate-500 mt-0.5">
                Bulk feeds: {(schedulerStatus.bulk_providers || []).join(', ') || 'None'} · Scheduler: {schedulerStatus.is_collecting ? 'Collecting...' : schedulerStatus.is_running ? (schedulerStatus.offline_demo_mode ? 'Idle (Offline Demo)' : 'Active') : 'Stopped'}
              </p>
            )}
          </div>
          <div className="flex items-center gap-2">
            <span className="text-[10px] font-mono text-slate-500">{syncHistory.length} recent run(s)</span>
            <button
              type="button"
              onClick={() => {
                setRefreshingHistory(true);
                loadStatus();
              }}
              className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[10px] font-mono text-cyan-400 border border-slate-700"
            >
              Refresh
            </button>
          </div>
        </div>
        {syncHistory.length === 0 ? (
          <p className="text-xs text-slate-500 font-mono">No CTI collection runs recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[11px] font-mono">
              <thead className="text-slate-500 border-b border-slate-800">
                <tr>
                  <th className="py-1.5 pr-3">Completed (UTC)</th>
                  <th className="py-1.5 pr-3">Trigger</th>
                  <th className="py-1.5 pr-3">Status</th>
                  <th className="py-1.5 pr-3">Counts (I/U/S/F)</th>
                  <th className="py-1.5 pr-3">Queried</th>
                  <th className="py-1.5">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-300">
                {syncHistory.map((run) => {
                  const errText = run.error || (run.provider_outcomes || []).find((p) => p.error)?.error || '';
                  return (
                    <tr key={run.run_id || run.started_at}>
                      <td className="py-1.5 pr-3 whitespace-nowrap">{String(run.completed_at || run.started_at || '').slice(0, 19).replace('T', ' ')}</td>
                      <td className="py-1.5 pr-3 whitespace-nowrap text-slate-400">{run.trigger_type || 'unknown'}</td>
                      <td className="py-1.5 pr-3 whitespace-nowrap">
                        <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          run.status === 'success' ? 'bg-emerald-950 text-emerald-400 border border-emerald-800/60' :
                          run.status === 'partial_success' ? 'bg-amber-950 text-amber-400 border border-amber-800/60' :
                          run.status === 'no_eligible_providers' ? 'bg-slate-800 text-slate-300 border border-slate-700' :
                          'bg-rose-950 text-rose-400 border border-rose-800/60'
                        }`}>
                          {run.status || 'unknown'}
                        </span>
                      </td>
                      <td className="py-1.5 pr-3 whitespace-nowrap">
                        {run.inserted_count ?? 0}/{run.updated_count ?? 0}/{run.skipped_duplicates ?? 0}/{run.failed_count ?? 0}
                      </td>
                      <td className="py-1.5 pr-3 text-slate-400">
                        {Array.isArray(run.queried_providers) && run.queried_providers.length > 0
                          ? run.queried_providers.join(', ')
                          : (run.unreachable_providers?.length ? `Unreachable: ${run.unreachable_providers.join(', ')}` : 'None')}
                      </td>
                      <td className="py-1.5 text-slate-400 max-w-[200px] truncate" title={errText || 'OK'}>
                        {errText || '—'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Demo Reset Card */}
      <div className="p-5 rounded-xl bg-slate-900/60 border border-rose-900/40 space-y-3">
        <h3 className="text-sm font-semibold text-white flex items-center gap-2">
          <RotateCcw className="w-4 h-4 text-rose-400" />
          <span>Reset Demonstration Data</span>
        </h3>
        <p className="text-xs text-slate-400">
          Re-populates the platform with curated AlienVault OTX pulses, AbuseIPDB blacklists, VirusTotal reports,
          and Zeek simulated network logs. Safe for academic viva demonstrations.
        </p>
        {confirmingReset ? (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleResetDemoDb}
              disabled={resetting || !isAdmin}
              className="px-4 py-2 rounded-xl font-semibold text-xs bg-rose-600 hover:bg-rose-500 text-white transition-all"
            >
              {resetting ? 'Resetting Database...' : 'Confirm Reset & Re-Seed'}
            </button>
            <button
              type="button"
              onClick={() => setConfirmingReset(false)}
              disabled={resetting}
              className="px-3 py-2 rounded-xl font-semibold text-xs bg-slate-800 hover:bg-slate-700 text-slate-300"
            >
              Cancel
            </button>
          </div>
        ) : (
          <button
            type="button"
            onClick={() => setConfirmingReset(true)}
            disabled={resetting || !isAdmin}
            className={`px-4 py-2 rounded-xl font-semibold text-xs transition-all border ${
              isAdmin
                ? 'bg-rose-600/20 hover:bg-rose-600/30 text-rose-300 border-rose-500/30'
                : 'bg-slate-800/50 text-slate-500 border-slate-800 cursor-not-allowed'
            }`}
          >
            {isAdmin ? 'Reset & Re-Seed Demo Database' : 'Reset Database (Admin Only)'}
          </button>
        )}
      </div>
    </div>
  );
}
