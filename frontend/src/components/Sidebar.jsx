import React, { useState, useEffect, useRef } from 'react';
import {
  LayoutDashboard,
  Search,
  Network,
  Calculator,
  Grid,
  Radio,
  BarChart3,
  Settings,
  Users,
  Flame,
  Cpu,
  X,
  RefreshCw
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { api, formatSyncNotice } from '../api/client';

const navItems = [
  { id: 'dashboard', label: 'SOC Overview', icon: LayoutDashboard, badge: null },
  { id: 'iocs', label: 'IOC Investigation', icon: Search, badge: 'CTI' },
  { id: 'correlation', label: 'Alert Correlation', icon: Network, badge: 'Engine' },
  { id: 'scoring', label: 'Risk Scoring & AI', icon: Calculator, badge: 'ML' },
  { id: 'mitre', label: 'MITRE ATT&CK', icon: Grid, badge: null },
  { id: 'telemetry', label: 'Network Telemetry', icon: Radio, badge: 'Logs' },
  { id: 'evaluation', label: 'Academic Benchmark', icon: BarChart3, badge: 'Obj 7' },
  { id: 'settings', label: 'System Settings', icon: Settings, badge: null },
];

export default function Sidebar({ activeTab, setActiveTab, isOpen = false, onClose }) {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [sysStatus, setSysStatus] = useState(null);
  const [mobileSyncing, setMobileSyncing] = useState(false);
  const [mobileSyncNotice, setMobileSyncNotice] = useState(null);
  const closeButtonRef = useRef(null);

  useEffect(() => {
    if (!isOpen) return undefined;
    closeButtonRef.current?.focus();
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') {
        onClose?.();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen, onClose]);

  useEffect(() => {
    let isMounted = true;
    api.getSystemStatus()
      .then((data) => {
        if (isMounted) setSysStatus(data);
      })
      .catch(() => {});
    return () => { isMounted = false; };
  }, []);

  const envDisplay = sysStatus?.environment
    ? (sysStatus.environment === 'development' ? (sysStatus.offline_demo_mode ? 'Development (Demo)' : 'Development') : sysStatus.environment)
    : (sysStatus?.offline_demo_mode ? 'Development (Demo)' : 'Development');

  const dbDisplay = sysStatus?.is_mongodb
    ? 'MongoDB (Active)'
    : (sysStatus?.database_mode || 'File-Backed Fallback (Single-Store)');

  const handleNavClick = (tabId) => {
    setActiveTab(tabId);
    onClose?.();
  };

  const sidebarContent = (
    <>
      <div className="space-y-6">
        <div>
          <div className="px-3 mb-2 flex items-center justify-between text-[11px] font-semibold tracking-wider text-slate-500 uppercase font-mono">
            <span>SOC Operations</span>
            {onClose && (
              <button
                ref={closeButtonRef}
                type="button"
                onClick={onClose}
                aria-label="Close navigation menu"
                className="md:hidden p-1 rounded text-slate-400 hover:text-white"
              >
                <X className="w-4 h-4" />
              </button>
            )}
          </div>
          <nav className="space-y-1">
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => handleNavClick(item.id)}
                  className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-all ${
                    isActive
                      ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/30 shadow-sm'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900 border border-transparent'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-cyan-400' : 'text-slate-500'}`} />
                    <span className="truncate">{item.label}</span>
                  </div>
                  {item.badge && (
                    <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded font-bold whitespace-nowrap shrink-0 ${
                      isActive ? 'bg-cyan-950 text-cyan-300' : 'bg-slate-800 text-slate-400'
                    }`}>
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Admin Navigation Section (Hidden from Analysts) */}
        {isAdmin && (
          <div>
            <div className="px-3 mb-2 text-[11px] font-semibold tracking-wider text-amber-500/80 uppercase font-mono">
              Administration
            </div>
            <nav className="space-y-1">
              <button
                onClick={() => handleNavClick('users')}
                className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-all ${
                  activeTab === 'users'
                    ? 'bg-amber-500/10 text-amber-400 border border-amber-500/30 shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900 border border-transparent'
                }`}
              >
                <div className="flex items-center gap-3">
                  <Users className={`w-4 h-4 ${activeTab === 'users' ? 'text-amber-400' : 'text-slate-500'}`} />
                  <span>User Management</span>
                </div>
                <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded font-bold ${
                  activeTab === 'users' ? 'bg-amber-950 text-amber-300' : 'bg-slate-800 text-slate-400'
                }`}>
                  Admin
                </span>
              </button>
            </nav>
          </div>
        )}

        {/* Mobile Quick Actions (Secondary controls moved from compact mobile header) */}
        <div className="sm:hidden space-y-2">
          <button
            type="button"
            disabled={mobileSyncing}
            onClick={async () => {
              setMobileSyncing(true);
              setMobileSyncNotice(null);
              try {
                const res = await api.syncFeeds();
                const updated = await api.getSystemStatus();
                setSysStatus(updated);
                window.dispatchEvent(new Event('threatlens-refreshed'));
                setMobileSyncNotice(formatSyncNotice(res));
              } catch (err) {
                setMobileSyncNotice({ type: 'error', text: err?.message ? `Sync error: ${err.message}` : 'Sync failed' });
              } finally {
                setMobileSyncing(false);
              }
            }}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 disabled:opacity-60"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${mobileSyncing ? 'animate-spin' : ''}`} />
            <span>{mobileSyncing ? 'Syncing...' : 'Sync CTI Feeds'}</span>
          </button>
          {mobileSyncNotice && (
            <p
              className={`text-[11px] font-mono px-2 py-1 rounded border ${
                mobileSyncNotice.type === 'error'
                  ? 'text-red-300 bg-red-950/50 border-red-900/60'
                  : mobileSyncNotice.type === 'warning'
                    ? 'text-amber-300 bg-amber-950/50 border-amber-900/60'
                    : 'text-emerald-300 bg-emerald-950/50 border-emerald-900/60'
              }`}
            >
              {mobileSyncNotice.text}
            </p>
          )}
        </div>

        {/* Platform Status Card */}
        <div className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 text-xs text-slate-400 space-y-2">
          <div className="flex items-center gap-2 text-white font-semibold">
            <Cpu className="w-4 h-4 text-cyan-400" />
            <span>Operational Status</span>
          </div>
          <p className="text-[11px] text-slate-400 leading-relaxed font-mono">
            Environment: <span className="text-cyan-400">{envDisplay}</span><br />
            Engine: <span className="text-slate-200">Multi-Factor Correlation</span><br />
            Persistence: <span className="text-slate-300">{dbDisplay}</span>
          </p>
        </div>
      </div>

      <div className="pt-4 border-t border-slate-800 text-[11px] text-slate-500 text-center font-mono">
        ThreatLens Engine v1.0.0
      </div>
    </>
  );

  return (
    <>
      <aside className="hidden md:flex w-64 border-r border-slate-800 bg-slate-950/50 flex-col justify-between p-4 shrink-0">
        {sidebarContent}
      </aside>
      {isOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Navigation menu"
          className="fixed inset-0 z-50 flex md:hidden"
        >
          <button
            type="button"
            aria-label="Close navigation backdrop"
            className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm"
            onClick={onClose}
          />
          <aside className="relative z-10 w-64 max-w-[80vw] h-full overflow-y-auto border-r border-slate-800 bg-slate-950 flex flex-col justify-between p-4 shrink-0">
            {sidebarContent}
          </aside>
        </div>
      )}
    </>
  );
}
