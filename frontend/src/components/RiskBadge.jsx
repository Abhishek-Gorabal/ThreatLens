import React from 'react';

export function classifySeverity(score) {
  const num = Number(score);
  if (!Number.isFinite(num)) return 'INFORMATIONAL';
  if (num >= 80) return 'CRITICAL';
  if (num >= 60) return 'HIGH';
  if (num >= 40) return 'MEDIUM';
  if (num >= 20) return 'LOW';
  return 'INFORMATIONAL';
}

export default function RiskBadge({ score, label, size = 'md' }) {
  const getStyle = () => {
    const s = String(label || '').toUpperCase();
    if (s === 'CRITICAL' || score >= 80) {
      return 'bg-rose-950/70 text-rose-300 border-rose-500/40 ring-rose-500/20';
    }
    if (s === 'HIGH' || score >= 60) {
      return 'bg-amber-950/70 text-amber-300 border-amber-500/40 ring-amber-500/20';
    }
    if (s === 'MEDIUM' || score >= 40) {
      return 'bg-sky-950/70 text-sky-300 border-sky-500/40 ring-sky-500/20';
    }
    if (s === 'LOW' || score >= 20) {
      return 'bg-emerald-950/70 text-emerald-300 border-emerald-500/40 ring-emerald-500/20';
    }
    return 'bg-slate-800 text-slate-400 border-slate-700 ring-slate-600/20';
  };

  const sz = size === 'sm' ? 'px-2 py-0.5 text-xs' : 'px-2.5 py-1 text-xs font-semibold';

  return (
    <span className={`inline-flex items-center gap-1.5 rounded-md border ring-1 font-mono uppercase tracking-wider ${getStyle()} ${sz}`}>
      <span className="w-1.5 h-1.5 rounded-full bg-current animate-pulse"></span>
      {score !== undefined && score !== null && (
        <span className="font-bold">{typeof score === 'number' ? score.toFixed(1) : score}</span>
      )}
      {label && <span>{label}</span>}
    </span>
  );
}
