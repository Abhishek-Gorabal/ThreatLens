import React from 'react';

export default function SourceTag({ source, isSimulated, dataOrigin }) {
  const getBadge = () => {
    const s = String(source || '').toLowerCase();
    if (s.includes('otx') || s.includes('alienvault')) {
      return { text: 'AlienVault OTX', bg: 'bg-emerald-950/60 text-emerald-400 border-emerald-500/30' };
    }
    if (s.includes('urlhaus')) {
      return { text: 'URLhaus', bg: 'bg-indigo-950/60 text-indigo-400 border-indigo-500/30' };
    }
    if (s.includes('feodo')) {
      return { text: 'Feodo Tracker', bg: 'bg-teal-950/60 text-teal-400 border-teal-500/30' };
    }
    if (s.includes('abuse')) {
      return { text: 'AbuseIPDB', bg: 'bg-orange-950/60 text-orange-400 border-orange-500/30' };
    }
    if (s.includes('virustotal') || s.includes('vt')) {
      return { text: 'VirusTotal', bg: 'bg-blue-950/60 text-blue-400 border-blue-500/30' };
    }
    if (isSimulated || s.includes('simulat')) {
      return { text: 'Simulated CTI Feed', bg: 'bg-purple-950/60 text-purple-300 border-purple-500/30' };
    }
    return { text: source || 'Local Source', bg: 'bg-slate-800 text-slate-300 border-slate-700' };
  };

  const getProvenanceBadge = () => {
    if (dataOrigin === 'live_api') {
      return { text: 'Live API intelligence', bg: 'bg-emerald-950/80 text-emerald-400 border-emerald-800/80' };
    }
    if (dataOrigin === 'cached_feed') {
      return { text: 'Disk cache', bg: 'bg-sky-950/80 text-sky-400 border-sky-800/80' };
    }
    if (dataOrigin === 'curated_fallback') {
      return { text: 'Curated fallback', bg: 'bg-amber-950/80 text-amber-400 border-amber-800/80' };
    }
    if (dataOrigin === 'live_capture') {
      return { text: 'Live host connection metadata', bg: 'bg-cyan-950/80 text-cyan-400 border-cyan-800/80' };
    }
    if (dataOrigin === 'imported_file') {
      return { text: 'Imported file evidence', bg: 'bg-blue-950/80 text-blue-400 border-blue-800/80' };
    }
    if (isSimulated || dataOrigin === 'synthetic' || dataOrigin === 'synthetic_sample') {
      return { text: 'Synthetic sample', bg: 'bg-violet-950 text-violet-400 border-violet-800' };
    }
    return null;
  };

  const badge = getBadge();
  const provBadge = getProvenanceBadge();

  return (
    <div className="inline-flex items-center gap-1.5 flex-wrap">
      <span className={`px-2 py-0.5 rounded text-xs border font-medium ${badge.bg}`}>
        {badge.text}
      </span>
      {provBadge && (
        <span className={`px-1.5 py-0.5 text-[10px] font-mono tracking-wider border rounded font-semibold ${provBadge.bg}`}>
          {provBadge.text}
        </span>
      )}
    </div>
  );
}
