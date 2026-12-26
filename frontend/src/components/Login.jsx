import React, { useState, useEffect } from 'react';
import { Shield, Lock, User, AlertCircle, ArrowRight } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export default function Login() {
  const { login } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [demoPresets, setDemoPresets] = useState(null);

  useEffect(() => {
    // Only query demo presets when running in development mode
    if (import.meta.env.DEV) {
      fetch('/api/v1/auth/demo-presets')
        .then(res => (res.ok ? res.json() : null))
        .then(data => {
          if (data && data.enabled) {
            setDemoPresets(data);
          }
        })
        .catch(() => {
          setDemoPresets(null);
        });
    }
  }, []);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      await login(username, password);
    } catch (err) {
      setError(err.message || 'Authentication failed. Check credentials.');
    } finally {
      setLoading(false);
    }
  };

  const handleQuickLogin = async (userType) => {
    if (!demoPresets || !demoPresets[userType]) return;
    setError('');
    setLoading(true);
    try {
      const presetUser = demoPresets[userType].username;
      const presetPass = demoPresets[userType].password;
      setUsername(presetUser);
      setPassword(presetPass);
      await login(presetUser, presetPass);
    } catch (err) {
      setError(err.message || 'Login failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#060910] text-slate-100 flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-slate-900/80 border border-slate-800 rounded-2xl p-6 sm:p-8 backdrop-blur-xl shadow-2xl shadow-cyan-950/20">
        <div className="text-center mb-6">
          <div className="inline-flex w-14 h-14 rounded-2xl bg-gradient-to-br from-cyan-500 to-blue-600 items-center justify-center shadow-lg shadow-cyan-500/20 ring-1 ring-white/20 mb-3">
            <Shield className="w-7 h-7 text-white" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-white">ThreatLens SOC Access</h1>
          <p className="text-xs text-slate-400 mt-1">
            Threat Intelligence Platform with Correlation-Based Risk Scoring
          </p>
          <div className="mt-2 flex items-center justify-center gap-2">
            <span className="text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800">
              SOC Security Gateway
            </span>
            <span className="text-[10px] font-mono text-slate-400">ThreatLens Platform v1.0.0</span>
          </div>
        </div>

        {error && (
          <div
            role="alert"
            className="mb-4 p-3 rounded-xl bg-rose-950/50 border border-rose-800/80 text-rose-300 text-xs flex items-center gap-2"
          >
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5">
              Username
            </label>
            <div className="relative">
              <User className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-10 pr-4 py-2.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-colors"
                placeholder="Enter username"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5">
              Password
            </label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="w-full bg-slate-950 border border-slate-800 rounded-xl pl-10 pr-4 py-2.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition-colors"
                placeholder="Enter password"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 font-bold text-xs tracking-wide transition-all shadow-lg shadow-cyan-500/20 flex items-center justify-center gap-2"
          >
            <span>{loading ? 'Authenticating...' : 'Sign In to Console'}</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </form>

        {/* Development-Only Demo Credentials (Hidden in Production) */}
        {demoPresets && (
          <div className="mt-6 pt-5 border-t border-slate-800">
            <p className="text-[11px] font-mono text-cyan-400 text-center mb-2.5 uppercase tracking-wider font-semibold">
              Development Quick-Fill Credentials
            </p>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => handleQuickLogin('analyst')}
                disabled={loading}
                className="p-2.5 rounded-xl bg-slate-950 hover:bg-slate-800 border border-cyan-800/60 text-left transition-colors"
              >
                <div className="flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-cyan-400"></span>
                  <span className="text-xs font-bold text-white">Analyst</span>
                </div>
                <p className="text-[10px] text-slate-400 mt-0.5">Investigation & ML</p>
              </button>

              <button
                type="button"
                onClick={() => handleQuickLogin('admin')}
                disabled={loading}
                className="p-2.5 rounded-xl bg-slate-950 hover:bg-slate-800 border border-amber-800/60 text-left transition-colors"
              >
                <div className="flex items-center gap-1.5">
                  <span className="w-2 h-2 rounded-full bg-amber-400"></span>
                  <span className="text-xs font-bold text-white">SOC Admin</span>
                </div>
                <p className="text-[10px] text-slate-400 mt-0.5">API Keys & Reset DB</p>
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
