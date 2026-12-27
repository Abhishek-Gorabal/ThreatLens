import React, { useState, useEffect } from 'react';
import { Shield, Activity, RefreshCw, Database, Terminal, User, LogOut, KeyRound, Menu } from 'lucide-react';
import { api, formatSyncNotice } from '../api/client';
import { useAuth } from '../context/AuthContext';
import ChangePasswordModal from './ChangePasswordModal';

export default function Navbar({ onToggleSidebar, sidebarOpen = false }) {
  const { user, logout } = useAuth();
  const [syncing, setSyncing] = useState(false);
  const [syncNotice, setSyncNotice] = useState(null);
  const [status, setStatus] = useState(null);
  const [showPasswordModal, setShowPasswordModal] = useState(false);

  useEffect(() => {
    api.getSystemStatus().then(setStatus).catch(() => {});
  }, []);

  const handleSync = async () => {
    setSyncing(true);
    setSyncNotice(null);
    try {
      const res = await api.syncFeeds();
      const updated = await api.getSystemStatus();
      setStatus(updated);
      setSyncNotice(formatSyncNotice(res));
      window.dispatchEvent(new Event('threatlens-refreshed'));
    } catch (err) {
      console.error(err);
      setSyncNotice({ type: 'error', text: err?.message ? `Sync error: ${err.message}` : 'Sync failed' });
    } finally {
      setSyncing(false);
      setTimeout(() => setSyncNotice(null), 6000);
    }
  };

  return (
    <>
      <header className="h-16 border-b border-slate-800 bg-slate-950/80 backdrop-blur-md px-3 sm:px-6 flex items-center justify-between gap-2 sticky top-0 z-40">
        <div className="flex items-center gap-2 sm:gap-3 min-w-0">
          {onToggleSidebar && (
            <button
              type="button"
              onClick={onToggleSidebar}
              aria-label="Toggle navigation menu"
              aria-expanded={sidebarOpen}
              className="md:hidden p-2 rounded-lg bg-slate-900 border border-slate-800 text-slate-300 hover:text-white hover:border-slate-700 shrink-0"
            >
              <Menu className="w-5 h-5" />
            </button>
          )}
          <div className="w-8 h-8 sm:w-10 sm:h-10 rounded-xl bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/20 ring-1 ring-white/20 shrink-0">
            <Shield className="w-4 h-4 sm:w-5 sm:h-5 text-white" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="text-base sm:text-lg font-bold tracking-tight text-white font-sans truncate">ThreatLens</h1>
              <span className="hidden sm:inline-block text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 shrink-0">
                v1.0 VTU
              </span>
            </div>
            <p className="text-xs text-slate-400 hidden sm:block truncate">
              Threat Intelligence Platform with Correlation-Based Risk Scoring
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 sm:gap-4 shrink-0">
          {/* System Health Pill */}
          <div className="hidden md:flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs">
            <div className="w-2 h-2 rounded-full bg-emerald-500 animate-ping"></div>
            <span className="text-slate-400">Database:</span>
            <span className="font-mono font-medium text-emerald-400">
              {status?.database_mode || 'Active Engine'}
            </span>
          </div>

          {/* CTI Sync Feedback Pill */}
          {syncNotice && (
            <span
              role={syncNotice.type === 'error' ? 'alert' : 'status'}
              className={`hidden xl:inline-block px-2.5 py-1 rounded-lg text-[10px] font-mono border max-w-[200px] truncate ${
                syncNotice.type === 'success'
                  ? 'bg-emerald-950/70 text-emerald-300 border-emerald-700/60'
                  : syncNotice.type === 'warning'
                    ? 'bg-amber-950/70 text-amber-300 border-amber-700/60'
                    : 'bg-rose-950/70 text-rose-300 border-rose-700/60'
              }`}
              title={syncNotice.text}
            >
              {syncNotice.text}
            </span>
          )}

          {/* CTI Sync Button */}
          <button
            onClick={handleSync}
            disabled={syncing}
            className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition-all hover:border-cyan-500/50 shrink-0"
            title="Sync bulk CTI feeds (Feodo Tracker; URLhaus if configured)"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${syncing ? 'animate-spin' : ''}`} />
            <span className="hidden sm:inline">{syncing ? 'Syncing...' : 'Sync CTI Feeds'}</span>
          </button>

          {/* User Profile & Role */}
          <div className="flex items-center gap-1.5 sm:gap-2 pl-2 sm:pl-3 border-l border-slate-800 shrink-0">
            <div className="hidden sm:flex w-8 h-8 rounded-full bg-slate-800 border border-slate-700 items-center justify-center text-cyan-400 text-xs font-bold font-mono shrink-0">
              {user?.username ? user.username.substring(0, 2).toUpperCase() : 'AG'}
            </div>
            <div className="text-left hidden lg:block">
              <div className="flex items-center gap-1.5">
                <p className="text-xs font-semibold text-white leading-none">{user?.username || 'SOC Analyst'}</p>
                <span className={`text-[9px] font-mono font-bold px-1 py-0.5 rounded ${
                  user?.role === 'admin' ? 'bg-amber-950 text-amber-400 border border-amber-800' : 'bg-cyan-950 text-cyan-400 border border-cyan-800'
                }`}>
                  {(user?.role || 'analyst').toUpperCase()}
                </span>
              </div>
              <p className="text-[10px] text-slate-400 leading-none mt-1">ThreatLens SOC Console</p>
            </div>

            {/* Change Password Button */}
            <button
              type="button"
              onClick={() => setShowPasswordModal(true)}
              aria-label="Change Password"
              className="p-1.5 rounded-lg text-slate-400 hover:text-cyan-400 hover:bg-slate-800 transition-colors shrink-0"
              title="Change Password"
            >
              <KeyRound className="w-4 h-4" />
            </button>

            {/* Sign Out Button */}
            <button
              type="button"
              onClick={logout}
              aria-label="Sign Out"
              className="p-1.5 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-slate-800 transition-colors shrink-0"
              title="Sign Out"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </header>

      {/* Change Password Modal */}
      <ChangePasswordModal
        isOpen={showPasswordModal}
        onClose={() => setShowPasswordModal(false)}
      />
    </>
  );
}
