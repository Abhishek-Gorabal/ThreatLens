import React from 'react';

export default function MetricCard({ title, value, subtitle, icon: Icon, color = 'cyan', change }) {
  const colorMap = {
    cyan: 'from-cyan-500/10 to-transparent border-cyan-500/30 text-cyan-400',
    rose: 'from-rose-500/10 to-transparent border-rose-500/30 text-rose-400',
    amber: 'from-amber-500/10 to-transparent border-amber-500/30 text-amber-400',
    emerald: 'from-emerald-500/10 to-transparent border-emerald-500/30 text-emerald-400',
    purple: 'from-purple-500/10 to-transparent border-purple-500/30 text-purple-400',
  };

  const currentStyle = colorMap[color] || colorMap.cyan;
  const isLongText = typeof value === 'string' && value.length > 10;

  return (
    <div className={`relative overflow-hidden rounded-xl bg-gradient-to-b ${currentStyle} border p-5 backdrop-blur-sm bg-slate-900/60 transition-all hover:border-slate-600 min-w-0`}>
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 min-w-0">{title}</span>
        {Icon && (
          <div className="p-2 rounded-lg bg-slate-800/80 border border-slate-700/50 shrink-0">
            <Icon className="w-5 h-5" />
          </div>
        )}
      </div>
      <div className="mt-3 flex flex-wrap items-baseline gap-2 min-w-0">
        <span
          className={`${
            isLongText ? 'text-xl sm:text-2xl leading-tight break-words' : 'text-3xl'
          } font-extrabold tracking-tight font-mono text-white min-w-0`}
        >
          {value}
        </span>
        {change && (
          <span className="text-xs font-medium text-emerald-400 font-mono shrink-0">
            {change}
          </span>
        )}
      </div>
      {subtitle && <p className="mt-1 text-xs text-slate-400 break-words">{subtitle}</p>}
    </div>
  );
}
