import React, { useState, useEffect } from 'react';
import { Grid, Shield, ExternalLink, Activity, Info, CheckCircle2 } from 'lucide-react';
import { api } from '../api/client';

export default function MitreCoverage() {
  const [matrixData, setMatrixData] = useState(null);
  const [selectedTechnique, setSelectedTechnique] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.getMitreMatrix()
      .then((data) => {
        setMatrixData(data);
        if (data?.techniques?.length > 0) {
          setSelectedTechnique(data.techniques[0]);
        }
      })
      .catch(console.error)
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight">MITRE ATT&CK Threat Mapping (Obj 6)</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Enterprise tactic & technique matrix mapped to currently identified indicators and correlated threats
          </p>
        </div>
        <div className="flex items-center gap-3 font-mono text-xs">
          <div className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-300">
            Covered Techniques: <span className="text-cyan-400 font-bold">{matrixData?.total_techniques_covered || 0}</span>
          </div>
          <div className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-300">
            Mapped Indicators: <span className="text-amber-400 font-bold">{matrixData?.total_active_iocs_mapped || 0}</span>
          </div>
        </div>
      </div>

      {/* Enterprise Tactics Ribbon */}
      <div className="overflow-x-auto pb-2">
        <div className="flex gap-2 min-w-max">
          {matrixData?.tactics?.map((tac) => (
            <div
              key={tac.tactic_id}
              className="p-3 rounded-xl bg-slate-900/70 border border-slate-800 w-44 shrink-0 space-y-1"
            >
              <div className="flex items-center justify-between">
                <span className="text-[10px] font-mono font-bold text-cyan-400">{tac.tactic_id}</span>
                <span className={`text-[10px] font-mono px-1.5 py-0.2 rounded font-bold ${
                  tac.count > 0 ? 'bg-amber-950 text-amber-300 border border-amber-800' : 'bg-slate-800 text-slate-500'
                }`}>
                  {tac.count} active
                </span>
              </div>
              <h4 className="text-xs font-semibold text-white truncate">{tac.tactic_name}</h4>
            </div>
          ))}
        </div>
      </div>

      {/* Main Split: Techniques Grid vs Technique Detail Drawer */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Techniques Grid */}
        <div className="lg:col-span-8 rounded-xl bg-slate-900/60 border border-slate-800 p-5 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <h3 className="text-sm font-semibold text-white">Adversary Techniques Catalog</h3>
            <span className="text-[11px] text-slate-500 font-mono">MITRE Enterprise v14</span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3 max-h-[550px] overflow-y-auto pr-1">
            {matrixData?.techniques?.map((tech) => {
              const isSelected = selectedTechnique?.technique_id === tech.technique_id;
              const hasThreats = tech.active_threat_count > 0;
              return (
                <div
                  key={tech.technique_id}
                  onClick={() => setSelectedTechnique(tech)}
                  className={`p-3.5 rounded-xl border cursor-pointer transition-all space-y-2 ${
                    isSelected
                      ? 'bg-slate-900 border-cyan-500 ring-1 ring-cyan-500/30 shadow-md'
                      : hasThreats
                      ? 'bg-slate-900/80 border-slate-700 hover:border-slate-600'
                      : 'bg-slate-950/40 border-slate-800/80 hover:border-slate-700 opacity-70'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-xs font-bold text-cyan-400">{tech.technique_id}</span>
                    {hasThreats && (
                      <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-rose-950 text-rose-300 border border-rose-800 font-bold">
                        {tech.active_threat_count} {tech.active_threat_count === 1 ? 'Threat' : 'Threats'}
                      </span>
                    )}
                  </div>
                  <h4 className="text-xs font-semibold text-white line-clamp-1">{tech.technique_name}</h4>
                  <p className="text-[10px] text-slate-400 truncate">{tech.tactic}</p>
                </div>
              );
            })}
          </div>
        </div>

        {/* Selected Technique Detail Drawer */}
        <div className="lg:col-span-4 min-w-0 rounded-xl bg-slate-900/60 border border-slate-800 p-5 space-y-5">
          {selectedTechnique ? (
            <>
              <div>
                <div className="flex items-center justify-between">
                  <span className="text-xs font-mono font-bold text-cyan-400">{selectedTechnique.technique_id}</span>
                  <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                    {selectedTechnique.tactic}
                  </span>
                </div>
                <h3 className="text-base font-bold text-white mt-1.5">{selectedTechnique.technique_name}</h3>
                <p className="text-xs text-slate-300 leading-relaxed mt-2 p-3 rounded-lg bg-slate-950 border border-slate-800">
                  {selectedTechnique.description}
                </p>
              </div>

              {/* Active Threats Mapped */}
              <div className="space-y-3">
                <div className="flex items-center justify-between text-xs font-mono">
                  <span className="font-semibold text-slate-400 uppercase">Associated Active IOCs</span>
                  <span className="text-amber-400 font-bold">{selectedTechnique.associated_iocs?.length || 0}</span>
                </div>

                <div className="space-y-2">
                  {selectedTechnique.associated_iocs?.length > 0 ? (
                    selectedTechnique.associated_iocs.map((iocVal) => (
                      <div
                        key={iocVal}
                        className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs text-white flex items-start justify-between gap-2 min-w-0"
                      >
                        <span className="min-w-0 break-all" title={iocVal}>{iocVal}</span>
                        <span className="text-[10px] text-rose-400 shrink-0">Weaponized</span>
                      </div>
                    ))
                  ) : (
                    <p className="text-xs text-slate-500 italic p-3 rounded bg-slate-950/60 border border-slate-800/40">
                      No active indicators currently flagged with this technique.
                    </p>
                  )}
                </div>
              </div>

              <div className="p-3 rounded-lg bg-cyan-950/20 border border-cyan-800/40 text-[11px] text-slate-400 flex items-start gap-2">
                <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                <span>
                  Technique definitions strictly follow MITRE ATT&CK v14 enterprise standard for academic demonstration.
                </span>
              </div>
            </>
          ) : (
            <div className="py-20 text-center text-slate-500 text-xs">
              Select a technique to view mapped IOC associations.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
