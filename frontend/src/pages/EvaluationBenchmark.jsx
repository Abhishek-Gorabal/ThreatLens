import React, { useState, useEffect } from 'react';
import {
  BarChart3,
  TrendingUp,
  CheckCircle,
  AlertTriangle,
  RefreshCw,
  Award,
  FileCheck,
  Percent,
  Layers
} from 'lucide-react';
import { api } from '../api/client';

export default function EvaluationBenchmark() {
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);

  const fetchBenchmark = async () => {
    setLoading(true);
    try {
      const data = await api.getEvaluationBenchmark();
      setReport(data);
    } catch (err) {
      console.error('Error fetching evaluation benchmark:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchBenchmark();
  }, []);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <span className="px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-cyan-950 text-cyan-400 border border-cyan-800">
              ACADEMIC OBJECTIVE 7
            </span>
            <span className="text-xs text-slate-400">VTU MCA Approved Evaluation Standard</span>
          </div>
          <h2 className="text-xl font-bold text-white tracking-tight mt-1">
            Empirical Evaluation: ThreatLens vs Baseline Raw Feeds
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Validation of threat prioritization accuracy using ground-truth labeled benchmark data
          </p>
        </div>
        <button
          onClick={fetchBenchmark}
          disabled={loading}
          className="flex items-center gap-2 px-3.5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition-all shadow-md shadow-cyan-500/20"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Rerun Benchmark Evaluation</span>
        </button>
      </div>

      {report && (
        <>
          {/* Executive Improvement Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-5 rounded-xl bg-slate-900/60 border border-emerald-500/30 space-y-1">
              <span className="text-[11px] font-mono uppercase text-emerald-400 font-bold block">
                Precision Improvement
              </span>
              <div className="text-3xl font-extrabold font-mono text-white">
                +{report.improvement_precision_pct}%
              </div>
              <p className="text-[11px] text-slate-400">
                From {(report.raw_baseline_metrics.precision * 100).toFixed(1)}% to{' '}
                {(report.threatlens_metrics.precision * 100).toFixed(1)}%
              </p>
            </div>

            <div className="p-5 rounded-xl bg-slate-900/60 border border-cyan-500/30 space-y-1">
              <span className="text-[11px] font-mono uppercase text-cyan-400 font-bold block">
                F1-Score Improvement
              </span>
              <div className="text-3xl font-extrabold font-mono text-white">
                +{report.improvement_f1_pct}%
              </div>
              <p className="text-[11px] text-slate-400">
                From {(report.raw_baseline_metrics.f1_score * 100).toFixed(1)}% to{' '}
                {(report.threatlens_metrics.f1_score * 100).toFixed(1)}%
              </p>
            </div>

            <div className="p-5 rounded-xl bg-slate-900/60 border border-amber-500/30 space-y-1">
              <span className="text-[11px] font-mono uppercase text-amber-400 font-bold block">
                False Positive Reduction
              </span>
              <div className="text-3xl font-extrabold font-mono text-white">
                {report.false_positive_reduction_pct}%
              </div>
              <p className="text-[11px] text-slate-400">
                Reduced analyst fatigue by filtering unverified noise
              </p>
            </div>

            <div className="p-5 rounded-xl bg-slate-900/60 border border-purple-500/30 space-y-1">
              <span className="text-[11px] font-mono uppercase text-purple-400 font-bold block">
                Ground-Truth Sample
              </span>
              <div className="text-3xl font-extrabold font-mono text-white">
                n = {report.sample_size}
              </div>
              <p className="text-[11px] text-slate-400">
                Balanced verification dataset (malicious & benign)
              </p>
            </div>
          </div>

          {/* Side-by-Side Confusion Matrices */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* 1. Baseline Raw Threat Data */}
            <div className="rounded-xl bg-slate-900/60 border border-slate-800 p-5 space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <div>
                  <h3 className="text-sm font-semibold text-white">Baseline: Raw Threat Feeds</h3>
                  <p className="text-xs text-slate-400 mt-0.5">Threshold: Raw feed confidence &ge; 50%</p>
                </div>
                <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-800 text-slate-300">
                  Uncorrelated
                </span>
              </div>

              {/* 2x2 Grid */}
              <div className="grid grid-cols-2 gap-3 text-center font-mono text-xs">
                <div className="p-4 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase block">True Positives (TP)</span>
                  <span className="text-2xl font-bold text-emerald-400">{report.raw_baseline_metrics.true_positives}</span>
                </div>
                <div className="p-4 rounded-lg bg-rose-950/40 border border-rose-800/60">
                  <span className="text-[10px] text-rose-400 uppercase block">False Positives (FP)</span>
                  <span className="text-2xl font-bold text-rose-400">{report.raw_baseline_metrics.false_positives}</span>
                </div>
                <div className="p-4 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase block">False Negatives (FN)</span>
                  <span className="text-2xl font-bold text-slate-300">{report.raw_baseline_metrics.false_negatives}</span>
                </div>
                <div className="p-4 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase block">True Negatives (TN)</span>
                  <span className="text-2xl font-bold text-cyan-400">{report.raw_baseline_metrics.true_negatives}</span>
                </div>
              </div>

              {/* Metrics Summary */}
              <div className="pt-2 border-t border-slate-800 space-y-1.5 text-xs font-mono">
                <div className="flex justify-between">
                  <span className="text-slate-400">Precision:</span>
                  <span className="text-white font-bold">{(report.raw_baseline_metrics.precision * 100).toFixed(1)}%</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Recall:</span>
                  <span className="text-white font-bold">{(report.raw_baseline_metrics.recall * 100).toFixed(1)}%</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">F1-Score:</span>
                  <span className="text-amber-400 font-bold">{(report.raw_baseline_metrics.f1_score * 100).toFixed(1)}%</span>
                </div>
              </div>
            </div>

            {/* 2. ThreatLens Platform */}
            <div className="rounded-xl bg-slate-900/60 border border-cyan-500/40 p-5 space-y-4 ring-1 ring-cyan-500/20">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <div>
                  <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                    <Award className="w-4 h-4 text-cyan-400" />
                    <span>Proposed System: ThreatLens</span>
                  </h3>
                  <p className="text-xs text-slate-400 mt-0.5">Threshold: Correlated Weighted Risk &ge; 60.0</p>
                </div>
                <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-950 text-cyan-400 border border-cyan-800">
                  Proposed Model
                </span>
              </div>

              {/* 2x2 Grid */}
              <div className="grid grid-cols-2 gap-3 text-center font-mono text-xs">
                <div className="p-4 rounded-lg bg-slate-950 border border-emerald-500/40">
                  <span className="text-[10px] text-emerald-400 uppercase block">True Positives (TP)</span>
                  <span className="text-2xl font-bold text-emerald-400">{report.threatlens_metrics.true_positives}</span>
                </div>
                <div className="p-4 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase block">False Positives (FP)</span>
                  <span className="text-2xl font-bold text-emerald-400">{report.threatlens_metrics.false_positives}</span>
                </div>
                <div className="p-4 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase block">False Negatives (FN)</span>
                  <span className="text-2xl font-bold text-slate-300">{report.threatlens_metrics.false_negatives}</span>
                </div>
                <div className="p-4 rounded-lg bg-slate-950 border border-cyan-500/40">
                  <span className="text-[10px] text-cyan-400 uppercase block">True Negatives (TN)</span>
                  <span className="text-2xl font-bold text-cyan-400">{report.threatlens_metrics.true_negatives}</span>
                </div>
              </div>

              {/* Metrics Summary */}
              <div className="pt-2 border-t border-slate-800 space-y-1.5 text-xs font-mono">
                <div className="flex justify-between">
                  <span className="text-slate-400">Precision:</span>
                  <span className="text-emerald-400 font-bold">{(report.threatlens_metrics.precision * 100).toFixed(1)}%</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Recall:</span>
                  <span className="text-emerald-400 font-bold">{(report.threatlens_metrics.recall * 100).toFixed(1)}%</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">F1-Score:</span>
                  <span className="text-cyan-400 font-bold">{(report.threatlens_metrics.f1_score * 100).toFixed(1)}%</span>
                </div>
              </div>
            </div>
          </div>

          {/* Academic Synopsis Methodology Statement */}
          <div className="p-5 rounded-xl bg-slate-900/60 border border-slate-800 space-y-2">
            <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300 font-mono flex items-center gap-2">
              <FileCheck className="w-4 h-4 text-cyan-400" />
              <span>Academic Evaluation Methodology & Findings (VTU Synopsis Obj 7)</span>
            </h4>
            <p className="text-xs text-slate-300 leading-relaxed font-sans">
              {report.methodology_summary}
            </p>
          </div>

          {/* Sample Verification Matrix */}
          <div className="rounded-xl bg-slate-900/60 border border-slate-800 overflow-hidden">
            <div className="p-4 border-b border-slate-800 flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-300 font-mono">
                BENCHMARK DATASET SAMPLE-LEVEL VERIFICATION
              </span>
              <span className="text-[11px] text-slate-500 font-mono">
                Ground Truth vs Raw Feeds vs ThreatLens
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 uppercase text-[11px]">
                  <tr>
                    <th className="py-2.5 px-3">Sample ID</th>
                    <th className="py-2.5 px-3">Indicator</th>
                    <th className="py-2.5 px-3">Ground Truth</th>
                    <th className="py-2.5 px-3">Raw Decision</th>
                    <th className="py-2.5 px-3">ThreatLens Score</th>
                    <th className="py-2.5 px-3">ThreatLens Decision</th>
                    <th className="py-2.5 px-3 text-right">Optimization Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 text-slate-300">
                  {report.detailed_benchmarks.map((row) => (
                    <tr key={row.id} className="hover:bg-slate-800/40 transition-colors">
                      <td className="py-2.5 px-3 font-bold text-cyan-400">{row.id}</td>
                      <td className="py-2.5 px-3 text-white max-w-xs truncate">{row.value}</td>
                      <td className="py-2.5 px-3">
                        <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          row.ground_truth.includes('(1)')
                            ? 'bg-rose-950 text-rose-300 border border-rose-800'
                            : 'bg-slate-800 text-slate-400'
                        }`}>
                          {row.ground_truth}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-slate-400">{row.raw_decision}</td>
                      <td className="py-2.5 px-3 font-bold text-cyan-400">{row.threatlens_score.toFixed(1)}</td>
                      <td className="py-2.5 px-3">
                        <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                          row.threatlens_decision === 'Escalated'
                            ? 'bg-rose-950 text-rose-300 border border-rose-800'
                            : 'bg-slate-800 text-slate-400'
                        }`}>
                          {row.threatlens_decision}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-right">
                        {row.result_status.includes('Improved') ? (
                          <span className="text-emerald-400 font-bold flex items-center justify-end gap-1">
                            <CheckCircle className="w-3.5 h-3.5" />
                            <span>FP Suppressed</span>
                          </span>
                        ) : (
                          <span className="text-slate-500">Consistent</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
