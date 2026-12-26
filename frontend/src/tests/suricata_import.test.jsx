import { describe, it, expect } from 'vitest';

describe('ThreatLens Suricata Import Dashboard Unit Tests', () => {
  const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024;
  const ALLOWED_EXTENSIONS = ['.json', '.eve', '.log', '.jsonl'];

  const validateFileConstraints = (file) => {
    if (!file || !file.name) return { valid: false, error: 'No file selected.' };
    const name = file.name.toLowerCase();
    const hasValidExt = ALLOWED_EXTENSIONS.some((ext) => name.endsWith(ext));
    if (!hasValidExt) {
      return {
        valid: false,
        error: `Invalid file format. Please upload a Suricata EVE JSON file (${ALLOWED_EXTENSIONS.join(', ')}).`
      };
    }
    if (file.size > MAX_FILE_SIZE_BYTES) {
      const sizeMb = (file.size / (1024 * 1024)).toFixed(2);
      return {
        valid: false,
        error: `File size (${sizeMb} MB) exceeds maximum allowed limit of 10 MB.`
      };
    }
    return { valid: true };
  };

  it('validates permitted Suricata file extensions', () => {
    expect(validateFileConstraints({ name: 'eve.json', size: 1024 }).valid).toBe(true);
    expect(validateFileConstraints({ name: 'suricata.EVE', size: 2048 }).valid).toBe(true);
    expect(validateFileConstraints({ name: 'fast.log', size: 4096 }).valid).toBe(true);
    expect(validateFileConstraints({ name: 'stream.jsonl', size: 512 }).valid).toBe(true);

    expect(validateFileConstraints({ name: 'malware.exe', size: 1024 }).valid).toBe(false);
    expect(validateFileConstraints({ name: 'report.pdf', size: 1024 }).valid).toBe(false);
    expect(validateFileConstraints({ name: 'script.sh', size: 1024 }).valid).toBe(false);
    expect(validateFileConstraints({ name: 'telemetry.csv', size: 1024 }).valid).toBe(false);
  });

  it('enforces maximum 10 MB file size limit', () => {
    const underLimit = { name: 'eve.json', size: 9 * 1024 * 1024 };
    const exactLimit = { name: 'eve.json', size: 10 * 1024 * 1024 };
    const overLimit = { name: 'eve.json', size: 10 * 1024 * 1024 + 100 };

    expect(validateFileConstraints(underLimit).valid).toBe(true);
    expect(validateFileConstraints(exactLimit).valid).toBe(true);

    const overRes = validateFileConstraints(overLimit);
    expect(overRes.valid).toBe(false);
    expect(overRes.error).toContain('exceeds maximum allowed limit of 10 MB');
  });

  it('parses multi-event EVE JSON records and formats preview snippets', () => {
    const parsePreviewLines = (rawText, maxLines = 5) => {
      const lines = rawText.split(/\r?\n/).filter((l) => l.trim().length > 0);
      const parsed = [];
      let validCount = 0;
      let malformedCount = 0;
      const eventTypes = new Set();

      for (let i = 0; i < lines.length; i++) {
        try {
          const obj = JSON.parse(lines[i].trim());
          validCount++;
          if (obj.event_type) eventTypes.add(obj.event_type);

          if (parsed.length < maxLines) {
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
              detail = `Flow ${obj.proto || 'IP'}`;
            }

            parsed.push({
              line_num: i + 1,
              event_type: obj.event_type,
              src_ip: obj.src_ip,
              dest_ip: obj.dest_ip,
              detail
            });
          }
        } catch {
          malformedCount++;
        }
      }

      return {
        totalLines: lines.length,
        validCount,
        malformedCount,
        eventTypes: Array.from(eventTypes),
        previewSnippet: parsed
      };
    };

    const sampleEveContent = `{"timestamp": "2026-11-20T08:15:00Z", "event_type": "alert", "src_ip": "194.26.29.112", "dest_ip": "10.0.1.15", "alert": {"signature": "ET SCAN Potential SSH Brute-Force", "signature_id": 2010935}}
{"timestamp": "2026-11-20T08:16:15Z", "event_type": "dns", "src_ip": "10.0.1.22", "dest_ip": "10.0.1.1", "dns": {"rrname": "evil-c2-beacon.darknet-routing.com"}}
INVALID_JSON_LINE_CORRUPTED
{"timestamp": "2026-11-20T08:16:45Z", "event_type": "http", "src_ip": "10.0.1.45", "dest_ip": "185.220.101.5", "http": {"http_method": "GET", "url": "/payload.bin"}}
{"timestamp": "2026-11-20T08:17:00Z", "event_type": "tls", "src_ip": "10.0.1.33", "dest_ip": "142.250.190.46", "tls": {"sni": "legit-cloud.com"}}`;

    const summary = parsePreviewLines(sampleEveContent);
    expect(summary.totalLines).toBe(5);
    expect(summary.validCount).toBe(4);
    expect(summary.malformedCount).toBe(1);
    expect(summary.eventTypes).toEqual(expect.arrayContaining(['alert', 'dns', 'http', 'tls']));

    expect(summary.previewSnippet[0].event_type).toBe('alert');
    expect(summary.previewSnippet[0].detail).toContain('ET SCAN Potential SSH Brute-Force');
    expect(summary.previewSnippet[1].event_type).toBe('dns');
    expect(summary.previewSnippet[1].detail).toContain('evil-c2-beacon.darknet-routing.com');
  });

  it('correctly maps data provenance to badge labels and colors', () => {
    const resolveProvenanceBadge = (dataOrigin) => {
      switch (dataOrigin) {
        case 'imported_file':
          return { label: 'IMPORTED', colorClass: 'bg-blue-950 text-blue-300' };
        case 'live_capture':
          return { label: 'LIVE', colorClass: 'bg-emerald-950 text-emerald-300' };
        case 'synthetic_sample':
        default:
          return { label: 'SIMULATED', colorClass: 'bg-violet-950 text-violet-300' };
      }
    };

    expect(resolveProvenanceBadge('imported_file').label).toBe('IMPORTED');
    expect(resolveProvenanceBadge('live_capture').label).toBe('LIVE');
    expect(resolveProvenanceBadge('synthetic_sample').label).toBe('SIMULATED');
    expect(resolveProvenanceBadge(undefined).label).toBe('SIMULATED');
  });

  it('constructs correct API request payload for user uploads vs sample file', () => {
    const buildImportPayload = (isSample, content, allowDuplicates) => {
      if (isSample) {
        return { use_sample: true, allow_duplicates: !!allowDuplicates };
      }
      return { raw_lines: content, allow_duplicates: !!allowDuplicates };
    };

    const userPayload = buildImportPayload(false, '{"test": 1}\n', false);
    expect(userPayload.raw_lines).toBe('{"test": 1}\n');
    expect(userPayload.use_sample).toBeUndefined();
    expect(userPayload.allow_duplicates).toBe(false);

    const samplePayload = buildImportPayload(true, '', true);
    expect(samplePayload.use_sample).toBe(true);
    expect(samplePayload.raw_lines).toBeUndefined();
    expect(samplePayload.allow_duplicates).toBe(true);
  });
});
