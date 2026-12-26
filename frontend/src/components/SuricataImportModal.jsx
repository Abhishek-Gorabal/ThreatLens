import React, { useState, useRef } from 'react';
import {
  UploadCloud,
  FileText,
  AlertTriangle,
  CheckCircle,
  X,
  FileCode,
  ShieldAlert,
  ArrowRight,
  RefreshCw,
  Clock,
  Layers,
  Database
} from 'lucide-react';
import { api } from '../api/client';

const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024; // 10 MB limit
const ALLOWED_EXTENSIONS = ['.json', '.eve', '.log', '.jsonl'];

export default function SuricataImportModal({ isOpen, onClose, onImportSuccess, setActiveTab }) {
  const [file, setFile] = useState(null);
  const [fileContent, setFileContent] = useState('');
  const [useSample, setUseSample] = useState(false);
  const [allowDuplicates, setAllowDuplicates] = useState(false);

  // Validation & Preview state
  const [previewLines, setPreviewLines] = useState([]);
  const [previewError, setPreviewError] = useState(null);
  const [validationSummary, setValidationSummary] = useState(null);
  const [isDragOver, setIsDragOver] = useState(false);

  // Ingestion state
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState(null);
  const [importResult, setImportResult] = useState(null);

  const fileInputRef = useRef(null);

  if (!isOpen) return null;

  const resetSelection = () => {
    setFile(null);
    setFileContent('');
    setUseSample(false);
    setPreviewLines([]);
    setPreviewError(null);
    setValidationSummary(null);
    setImportError(null);
    setImportResult(null);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const validateAndParseFile = (selectedFile) => {
    setImportError(null);
    setImportResult(null);
    setUseSample(false);

    if (!selectedFile) return;

    // 1. File extension validation
    const name = selectedFile.name.toLowerCase();
    const hasValidExt = ALLOWED_EXTENSIONS.some(ext => name.endsWith(ext));
    if (!hasValidExt) {
      setFile(null);
      setPreviewError(`Invalid file format. Please upload a Suricata EVE JSON file (${ALLOWED_EXTENSIONS.join(', ')}).`);
      setValidationSummary(null);
      return;
    }

    // 2. File size validation
    if (selectedFile.size > MAX_FILE_SIZE_BYTES) {
      setFile(null);
      const sizeMb = (selectedFile.size / (1024 * 1024)).toFixed(2);
      setPreviewError(`File size (${sizeMb} MB) exceeds maximum allowed limit of 10 MB.`);
      setValidationSummary(null);
      return;
    }

    setFile(selectedFile);
    setPreviewError(null);

    // Read file for preview and client-side record parsing
    const reader = new FileReader();
    reader.onload = (e) => {
      const text = e.target?.result || '';
      setFileContent(text);
      analyzeContent(text, selectedFile.name, selectedFile.size);
    };
    reader.onerror = () => {
      setPreviewError('Failed to read file contents.');
    };
    reader.readAsText(selectedFile);
  };

  const handleSelectSample = () => {
    resetSelection();
    setUseSample(true);
    setValidationSummary({
      fileName: 'suricata_sample_eve.json (Pre-packaged Synthetic Sample)',
      fileSizeFormatted: '4.8 KB',
      totalLines: 13,
      detectedEventTypes: ['alert', 'dns', 'http', 'tls', 'flow', 'stats'],
      validCount: 10,
      malformedCount: 3,
      hasAlerts: true
    });
    setPreviewLines([
      {
        line_num: 1,
        timestamp: '2026-11-20T08:15:00.123456+0000',
        event_type: 'alert',
        src_ip: '194.26.29.112',
        dest_ip: '10.0.1.15',
        detail: 'ET SCAN Potential SSH Brute-Force (SID: 2010935)'
      },
      {
        line_num: 2,
        timestamp: '2026-11-20T08:16:15.000000+0000',
        event_type: 'dns',
        src_ip: '10.0.1.22',
        dest_ip: '10.0.1.1',
        detail: 'Query: evil-c2-beacon.darknet-routing.com'
      },
      {
        line_num: 3,
        timestamp: '2026-11-20T08:16:45.000000+0000',
        event_type: 'http',
        src_ip: '10.0.1.45',
        dest_ip: '185.220.101.5',
        detail: 'GET http://malicious-update-server.cc/payload.bin'
      }
    ]);
  };

  const analyzeContent = (text, fileName, sizeBytes) => {
    const lines = text.split(/\r?\n/).filter(line => line.trim().length > 0);
    const totalLines = lines.length;

    if (totalLines === 0) {
      setPreviewError('The selected file is empty.');
      setValidationSummary(null);
      return;
    }

    const previewParsed = [];
    let validCount = 0;
    let malformedCount = 0;
    const detectedEventTypes = new Set();
    let hasAlerts = false;

    // Inspect first 200 lines for validation summary
    const sampleLimit = Math.min(lines.length, 200);
    for (let i = 0; i < sampleLimit; i++) {
      const lineStr = lines[i].trim();
      try {
        const obj = JSON.parse(lineStr);
        validCount++;
        if (obj.event_type) detectedEventTypes.add(obj.event_type);
        if (obj.event_type === 'alert') hasAlerts = true;

        if (previewParsed.length < 4) {
          let detail = '-';
          if (obj.event_type === 'alert') {
            detail = `${obj.alert?.signature || 'Alert'} (SID: ${obj.alert?.signature_id || 'N/A'})`;
          } else if (obj.event_type === 'dns') {
            detail = `Query: ${obj.dns?.rrname || '-'}`;
          } else if (obj.event_type === 'http') {
            detail = `${obj.http?.http_method || 'GET'} ${obj.http?.url || obj.http?.hostname || '-'}`;
          } else if (obj.event_type === 'tls') {
            detail = `SNI: ${obj.tls?.sni || obj.tls?.subject || '-'}`;
          } else if (obj.event_type === 'flow') {
            detail = `Flow ${obj.proto || 'IP'} ${obj.flow?.bytes_toclient || 0}B client / ${obj.flow?.bytes_toserver || 0}B server`;
          } else {
            detail = `Type: ${obj.event_type}`;
          }

          previewParsed.push({
            line_num: i + 1,
            timestamp: obj.timestamp || 'N/A',
            event_type: obj.event_type || 'unknown',
            src_ip: obj.src_ip || 'N/A',
            dest_ip: obj.dest_ip || 'N/A',
            detail
          });
        }
      } catch {
        malformedCount++;
      }
    }

    const sizeFormatted = sizeBytes < 1024 * 1024
      ? `${(sizeBytes / 1024).toFixed(1)} KB`
      : `${(sizeBytes / (1024 * 1024)).toFixed(2)} MB`;

    setValidationSummary({
      fileName,
      fileSizeFormatted: sizeFormatted,
      totalLines,
      detectedEventTypes: Array.from(detectedEventTypes),
      validCount,
      malformedCount,
      hasAlerts
    });
    setPreviewLines(previewParsed);
  };

  const handleDragOver = (e) => {
    e.preventDefault();
    setIsDragOver(true);
  };

  const handleDragLeave = (e) => {
    e.preventDefault();
    setIsDragOver(false);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setIsDragOver(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      validateAndParseFile(e.dataTransfer.files[0]);
    }
  };

  const handleExecuteImport = async () => {
    setImporting(true);
    setImportError(null);
    setImportResult(null);

    try {
      const payload = useSample
        ? { use_sample: true, allow_duplicates: allowDuplicates }
        : { raw_lines: fileContent, allow_duplicates: allowDuplicates };

      const res = await api.importSuricata(payload);
      setImportResult(res);

      // Trigger SSE & global dashboard refresh
      if (typeof window !== 'undefined') {
        window.dispatchEvent(new CustomEvent('threatlens-refreshed'));
      }
      if (onImportSuccess) {
        onImportSuccess(res);
      }
    } catch (err) {
      setImportError(err.message || 'Failed to ingest Suricata EVE JSON file.');
    } finally {
      setImporting(false);
    }
  };

  const handleViewIncidents = () => {
    onClose();
    if (setActiveTab) {
      setActiveTab('correlation');
    }
  };

  const handleViewTelemetry = () => {
    onClose();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-in fade-in duration-200">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="suricata-modal-title"
        className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-3xl overflow-hidden shadow-2xl flex flex-col max-h-[90vh]"
      >
        {/* Header */}
        <div className="p-4 sm:p-5 border-b border-slate-800 flex items-center justify-between bg-slate-950/70">
          <div className="flex items-center gap-3">
            <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/20 text-cyan-400">
              <UploadCloud className="w-5 h-5" />
            </div>
            <div>
              <h3 id="suricata-modal-title" className="text-base font-bold text-white flex items-center gap-2">
                Suricata EVE JSON Telemetry Ingestion
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-cyan-950 text-cyan-300 border border-cyan-800">
                  O(1) Streaming Engine
                </span>
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Ingest Suricata alerts, DNS queries, HTTP transactions, TLS SNI handshakes, and network flows
              </p>
            </div>
          </div>
          <button
            type="button"
            aria-label="Close Suricata import dialog"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Content Body */}
        <div className="p-5 overflow-y-auto space-y-5 text-xs text-slate-300 font-sans">
          {/* File Selector & Drag-Drop */}
          {!importResult && (
            <div className="space-y-4">
              <div
                onDragOver={handleDragOver}
                onDragLeave={handleDragLeave}
                onDrop={handleDrop}
                className={`border-2 border-dashed rounded-xl p-6 text-center transition-all ${
                  isDragOver
                    ? 'border-cyan-400 bg-cyan-950/20'
                    : 'border-slate-700 bg-slate-950/40 hover:border-slate-600'
                }`}
              >
                <input
                  type="file"
                  ref={fileInputRef}
                  onChange={(e) => validateAndParseFile(e.target.files?.[0])}
                  accept=".json,.eve,.log,.jsonl"
                  className="hidden"
                />
                <div className="flex flex-col items-center justify-center space-y-2">
                  <div className="p-3 rounded-full bg-slate-800/80 text-cyan-400">
                    <FileCode className="w-6 h-6" />
                  </div>
                  <div>
                    <span className="font-semibold text-white">Choose a Suricata EVE JSON file</span> or drag & drop here
                  </div>
                  <div className="text-[11px] text-slate-400 font-mono">
                    Supported extensions: .json, .eve, .log, .jsonl (Max size: 10 MB)
                  </div>
                  <div className="flex items-center gap-3 pt-2">
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="px-3.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition-all shadow-md shadow-cyan-500/20"
                    >
                      Browse Files
                    </button>
                    <span className="text-slate-500 font-mono">or</span>
                    <button
                      type="button"
                      onClick={handleSelectSample}
                      className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 font-medium text-xs border border-slate-700 transition-all"
                    >
                      Load Synthetic EVE Sample
                    </button>
                  </div>
                </div>
              </div>

              {/* Deduplication option checkbox */}
              <div className="flex items-center gap-2 p-2.5 rounded-lg bg-slate-950/40 border border-slate-800">
                <input
                  type="checkbox"
                  id="allowDuplicatesCheck"
                  checked={allowDuplicates}
                  onChange={(e) => setAllowDuplicates(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-900 text-cyan-500 focus:ring-cyan-500 focus:ring-offset-slate-950"
                />
                <label htmlFor="allowDuplicatesCheck" className="text-xs text-slate-300 cursor-pointer">
                  Allow duplicate event hashes (bypasses SHA-256 fingerprint deduplication check)
                </label>
              </div>

              {/* Client Validation Error */}
              {previewError && (
                <div className="p-3.5 rounded-xl bg-rose-950/40 border border-rose-500/40 flex items-start gap-2.5 text-rose-300">
                  <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold text-rose-200">Validation Error</div>
                    <div className="text-[11px] mt-0.5 text-rose-300/90">{previewError}</div>
                  </div>
                </div>
              )}

              {/* File Preview & Validation Summary */}
              {validationSummary && (
                <div className="p-4 rounded-xl bg-slate-950/60 border border-slate-800 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-2.5">
                    <div className="flex items-center gap-2">
                      <CheckCircle className="w-4 h-4 text-emerald-400" />
                      <span className="font-semibold text-white font-mono">{validationSummary.fileName}</span>
                      <span className="text-[11px] text-slate-400 font-mono">({validationSummary.fileSizeFormatted})</span>
                    </div>
                    <button
                      onClick={resetSelection}
                      className="text-[11px] text-slate-400 hover:text-slate-200 font-mono underline"
                    >
                      Clear Selection
                    </button>
                  </div>

                  {/* Summary Badges */}
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-center font-mono">
                    <div className="p-2 rounded bg-slate-900 border border-slate-800">
                      <div className="text-[10px] text-slate-400 uppercase">Total Lines</div>
                      <div className="text-sm font-bold text-white mt-0.5">{validationSummary.totalLines}</div>
                    </div>
                    <div className="p-2 rounded bg-slate-900 border border-slate-800">
                      <div className="text-[10px] text-slate-400 uppercase">Valid Records</div>
                      <div className="text-sm font-bold text-emerald-400 mt-0.5">{validationSummary.validCount}</div>
                    </div>
                    <div className="p-2 rounded bg-slate-900 border border-slate-800">
                      <div className="text-[10px] text-slate-400 uppercase">Skipped / Other</div>
                      <div className="text-sm font-bold text-slate-400 mt-0.5">{validationSummary.malformedCount}</div>
                    </div>
                    <div className="p-2 rounded bg-slate-900 border border-slate-800">
                      <div className="text-[10px] text-slate-400 uppercase">Event Types</div>
                      <div className="text-xs font-bold text-cyan-400 mt-1 truncate">
                        {validationSummary.detectedEventTypes.join(', ') || 'N/A'}
                      </div>
                    </div>
                  </div>

                  {/* Preview Snippet */}
                  {previewLines.length > 0 && (
                    <div className="space-y-1.5 pt-1">
                      <div className="text-[11px] font-semibold text-slate-400 uppercase font-mono">
                        Preview of Detected Records (First {previewLines.length}):
                      </div>
                      <div className="overflow-x-auto rounded border border-slate-800 bg-slate-900/90 max-h-40 overflow-y-auto">
                        <table className="w-full text-left font-mono text-[11px]">
                          <thead className="bg-slate-950 text-slate-400 uppercase text-[10px] border-b border-slate-800">
                            <tr>
                              <th className="py-1 px-2.5">#</th>
                              <th className="py-1 px-2.5">Type</th>
                              <th className="py-1 px-2.5">Endpoints</th>
                              <th className="py-1 px-2.5">Payload Details</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/60 text-slate-300">
                            {previewLines.map((p, idx) => (
                              <tr key={idx} className="hover:bg-slate-800/40">
                                <td className="py-1.5 px-2.5 text-slate-500">{p.line_num}</td>
                                <td className="py-1.5 px-2.5">
                                  <span className={`px-1.5 py-0.2 rounded text-[10px] font-bold uppercase ${
                                    p.event_type === 'alert'
                                      ? 'bg-rose-950 text-rose-300 border border-rose-800'
                                      : p.event_type === 'dns'
                                      ? 'bg-amber-950 text-amber-300 border border-amber-800'
                                      : 'bg-cyan-950 text-cyan-300 border border-cyan-800'
                                  }`}>
                                    {p.event_type}
                                  </span>
                                </td>
                                <td className="py-1.5 px-2.5 text-white">
                                  {p.src_ip} ➔ {p.dest_ip}
                                </td>
                                <td className="py-1.5 px-2.5 text-slate-400 truncate max-w-[280px]">
                                  {p.detail}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  {/* Security Notice */}
                  <div className="p-2.5 rounded bg-slate-900/80 border border-slate-800 text-[11px] text-slate-400 flex items-center gap-2">
                    <Database className="w-4 h-4 text-cyan-400 shrink-0" />
                    <span>
                      Events are streamed line-by-line in memory ($O(1)$) and assigned{' '}
                      <strong className="text-white font-mono">
                        {useSample ? 'synthetic_sample' : 'imported_file'}
                      </strong>{' '}
                      data provenance with genuine live capture protections.
                    </span>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Import Execution Error */}
          {importError && (
            <div className="p-3.5 rounded-xl bg-rose-950/40 border border-rose-500/40 flex items-start gap-2.5 text-rose-300">
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <div>
                <div className="font-semibold text-rose-200">Import Failed</div>
                <div className="text-[11px] mt-0.5 text-rose-300/90">{importError}</div>
              </div>
            </div>
          )}

          {/* Results Dashboard after Successful Ingestion */}
          {importResult && (
            <div className="space-y-4 animate-in fade-in duration-300">
              <div className="p-4 rounded-xl bg-emerald-950/30 border border-emerald-500/40 flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-lg bg-emerald-500/20 text-emerald-400">
                    <CheckCircle className="w-5 h-5" />
                  </div>
                  <div>
                    <div className="text-sm font-bold text-white flex items-center gap-2">
                      Suricata Ingestion Completed
                      <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-emerald-900 text-emerald-300">
                        {importResult.status}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5 font-mono">
                      Source: {importResult.file_source} | Provenance:{' '}
                      <span className="text-cyan-400 font-bold">{importResult.data_origin}</span> | Elapsed:{' '}
                      {importResult.processing_time_ms} ms
                    </div>
                  </div>
                </div>
              </div>

              {/* Metric Cards Grid */}
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 font-mono text-center">
                <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-400 uppercase">Total Lines Read</div>
                  <div className="text-lg font-bold text-white mt-1">{importResult.total_lines}</div>
                </div>
                <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-400 uppercase">Accepted Events</div>
                  <div className="text-lg font-bold text-emerald-400 mt-1">{importResult.ingested_count}</div>
                </div>
                <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-400 uppercase">Duplicate Skipped</div>
                  <div className="text-lg font-bold text-amber-400 mt-1">{importResult.duplicates_skipped}</div>
                </div>
                <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-400 uppercase">Malformed / Filtered</div>
                  <div className="text-lg font-bold text-slate-400 mt-1">{importResult.malformed_or_skipped_lines}</div>
                </div>
                <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-400 uppercase">Matched IOCs</div>
                  <div className="text-lg font-bold text-rose-400 mt-1">{importResult.matched_iocs_count}</div>
                </div>
                <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-400 uppercase">Incidents Generated</div>
                  <div className="text-lg font-bold text-purple-400 mt-1">
                    {importResult.correlated_incident_ids?.length || 0}
                  </div>
                </div>
              </div>

              {/* Matched Indicators & Incidents Callout */}
              {(importResult.matched_iocs?.length > 0 || importResult.correlated_incident_ids?.length > 0) && (
                <div className="p-4 rounded-xl bg-purple-950/40 border border-purple-500/40 space-y-3">
                  <div className="flex items-center gap-2 text-xs font-semibold text-purple-300">
                    <ShieldAlert className="w-4 h-4 text-purple-400" />
                    <span>Real-World Threat Correlation Matches Detected</span>
                  </div>

                  {importResult.matched_iocs?.length > 0 && (
                    <div>
                      <div className="text-[11px] text-slate-400 font-mono mb-1">Matched Threat Indicators:</div>
                      <div className="flex flex-wrap gap-1.5">
                        {importResult.matched_iocs.map((ioc, idx) => (
                          <span
                            key={idx}
                            className="px-2 py-0.5 rounded font-mono text-[11px] bg-rose-950 text-rose-300 border border-rose-800 font-bold"
                          >
                            {ioc}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {importResult.correlated_incident_ids?.length > 0 && (
                    <div>
                      <div className="text-[11px] text-slate-400 font-mono mb-1">Created Incident IDs:</div>
                      <div className="flex flex-wrap gap-1.5">
                        {importResult.correlated_incident_ids.map((incId, idx) => (
                          <span
                            key={idx}
                            className="px-2 py-0.5 rounded font-mono text-[11px] bg-purple-900 text-purple-200 border border-purple-700 font-bold"
                          >
                            {incId}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Footer Actions */}
        <div className="p-4 sm:p-5 border-t border-slate-800 bg-slate-950 flex flex-wrap items-center justify-between gap-3">
          {!importResult ? (
            <>
              <button
                type="button"
                onClick={onClose}
                disabled={importing}
                className="px-4 py-2 rounded-xl text-slate-400 hover:text-white hover:bg-slate-800 font-medium text-xs transition-colors"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleExecuteImport}
                disabled={importing || (!validationSummary && !useSample)}
                className={`flex items-center gap-2 px-5 py-2.5 rounded-xl font-semibold text-xs transition-all shadow-md ${
                  importing || (!validationSummary && !useSample)
                    ? 'bg-slate-800 text-slate-500 cursor-not-allowed border border-slate-700'
                    : 'bg-cyan-500 hover:bg-cyan-400 text-slate-950 shadow-cyan-500/20'
                }`}
              >
                {importing ? (
                  <>
                    <RefreshCw className="w-4 h-4 animate-spin" />
                    <span>Streaming & Ingesting EVE Records...</span>
                  </>
                ) : (
                  <>
                    <UploadCloud className="w-4 h-4" />
                    <span>Ingest Suricata Records</span>
                  </>
                )}
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                onClick={resetSelection}
                className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 font-medium text-xs border border-slate-700 transition-colors"
              >
                Import Another File
              </button>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleViewTelemetry}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-white font-medium text-xs border border-slate-700 transition-colors"
                >
                  View Telemetry Logs
                </button>
                {importResult.correlated_incident_ids?.length > 0 && (
                  <button
                    type="button"
                    onClick={handleViewIncidents}
                    className="flex items-center gap-1.5 px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white font-semibold text-xs transition-all shadow-md shadow-purple-600/20"
                  >
                    <span>Inspect Correlated Incidents</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}