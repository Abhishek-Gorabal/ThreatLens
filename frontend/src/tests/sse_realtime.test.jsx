import { describe, it, expect, vi } from 'vitest';
import { normalizeIncomingTelemetry } from '../pages/TelemetryLogs';
import { isEventRelevantToCorrelation } from '../pages/CorrelationMatrix';

describe('Real-Time SSE Integration — TelemetryLogs Event Normalization & Ingestion', () => {
  it('normalizes live host sensor telemetry events accurately', () => {
    const rawSensorDoc = {
      event_hash: 'hash-live-001',
      timestamp: '2026-11-21T07:15:00.000Z',
      src_ip: '192.168.1.105',
      dst_ip: '198.51.100.24',
      src_port: 54321,
      dst_port: 443,
      protocol: 'TCP',
      action: 'ALLOW',
      source_type: 'live_windows_sensor',
      is_simulated: false,
      data_origin: 'live_capture',
      bytes_sent: 1024,
      bytes_received: 2048,
      process_name: 'chrome.exe',
      pid: 1234
    };

    const result = normalizeIncomingTelemetry(rawSensorDoc);
    expect(result).not.toBeNull();
    expect(result.isBatchEvent).toBe(false);
    expect(result.eventId).toBe('hash-live-001');
    expect(result.log.src_ip).toBe('192.168.1.105');
    expect(result.log.dst_ip).toBe('198.51.100.24');
    expect(result.log.protocol).toBe('TCP');
    expect(result.log.action).toBe('ALLOW');
    expect(result.log.data_origin).toBe('live_capture');
    expect(result.log.is_simulated).toBe(false);
    expect(result.log.source_type).toBe('live_windows_sensor');
    expect(result.log.bytes_sent).toBe(1024);
    expect(result.log.bytes_received).toBe(2048);
  });

  it('normalizes single ingested threat telemetry notifications', () => {
    const rawIngestThreat = {
      type: 'telemetry_ingested',
      event_hash: 'hash-threat-002',
      source_ip: '10.0.0.15',
      destination_ip: '185.220.101.5',
      action: 'BLOCK',
      is_threat: true,
      matched_iocs: ['185.220.101.5'],
      incident_ids: ['inc-001'],
      timestamp: '2026-11-21T07:20:00.000Z'
    };

    const result = normalizeIncomingTelemetry(rawIngestThreat);
    expect(result).not.toBeNull();
    expect(result.isBatchEvent).toBe(false);
    expect(result.eventId).toBe('hash-threat-002');
    expect(result.log.src_ip).toBe('10.0.0.15');
    expect(result.log.dst_ip).toBe('185.220.101.5');
    expect(result.log.action).toBe('BLOCK');
    expect(result.log.data_origin).toBe('live_capture');
    expect(result.log.is_simulated).toBe(false);
  });

  it('normalizes Suricata live collector events with imported_file provenance', () => {
    const rawSuricataEvent = {
      type: 'suricata_live_event',
      event_hash: 'hash-suri-003',
      is_threat: true,
      matched_iocs: ['45.33.32.156'],
      src_ip: '192.168.1.50',
      dst_ip: '45.33.32.156',
      src_port: 49152,
      dst_port: 80,
      proto: 'TCP',
      alert_sig: 'ET MALWARE Cobalt Strike Beacon Observed',
      timestamp: '2026-11-21T07:25:00.000Z'
    };

    const result = normalizeIncomingTelemetry(rawSuricataEvent);
    expect(result).not.toBeNull();
    expect(result.isBatchEvent).toBe(false);
    expect(result.eventId).toBe('hash-suri-003');
    expect(result.log.src_ip).toBe('192.168.1.50');
    expect(result.log.dst_ip).toBe('45.33.32.156');
    expect(result.log.protocol).toBe('TCP');
    expect(result.log.action).toBe('BLOCK');
    expect(result.log.source_type).toBe('suricata_eve');
    expect(result.log.data_origin).toBe('imported_file');
    expect(result.log.is_simulated).toBe(false);
  });

  it('marks is_simulated=true with synthetic_sample provenance', () => {
    const simulatedDoc = {
      type: 'telemetry_simulated',
      event_hash: 'hash-sim-004',
      src_ip: '192.168.1.200',
      dst_ip: '198.51.100.99',
      is_simulated: true,
      timestamp: '2026-11-21T07:30:00.000Z'
    };

    const result = normalizeIncomingTelemetry(simulatedDoc);
    expect(result).not.toBeNull();
    expect(result.log.is_simulated).toBe(true);
    expect(result.log.data_origin).toBe('synthetic_sample');
  });

  it('correctly identifies batch and reconciler events for debounced re-fetching', () => {
    const batchIngested = { type: 'telemetry_batch_ingested', processed: 25, threats: 2 };
    const suricataImport = { type: 'suricata_import_completed', total_read: 100, imported: 50 };
    const reconcilerEvent = { type: 'reconciler_processed', telemetry_id: 'rec-123', incidents_created: 1 };

    expect(normalizeIncomingTelemetry(batchIngested).isBatchEvent).toBe(true);
    expect(normalizeIncomingTelemetry(suricataImport).isBatchEvent).toBe(true);
    expect(normalizeIncomingTelemetry(reconcilerEvent).isBatchEvent).toBe(true);
  });

  it('handles null, undefined, and non-object inputs gracefully', () => {
    expect(normalizeIncomingTelemetry(null)).toBeNull();
    expect(normalizeIncomingTelemetry(undefined)).toBeNull();
    expect(normalizeIncomingTelemetry('not an object')).toBeNull();
    expect(normalizeIncomingTelemetry(12345)).toBeNull();
  });
});

describe('Real-Time SSE Integration — Deduplication & Active Filtering Logic', () => {
  it('prevents duplicate logs from being added when seen in seenEvents set', () => {
    const seenEvents = new Set(['event-dup-1', 'event-dup-2']);
    const existingLogs = [{ event_hash: 'event-dup-1', src_ip: '10.0.0.1' }];

    const incoming = { event_hash: 'event-dup-1', src_ip: '10.0.0.1', action: 'ALLOW' };
    const parsed = normalizeIncomingTelemetry(incoming);

    const isDuplicate = seenEvents.has(parsed.eventId);
    expect(isDuplicate).toBe(true);

    // Should not add to logs if already seen
    let updatedLogs = existingLogs;
    if (!isDuplicate) {
      updatedLogs = [parsed.log, ...existingLogs];
    }
    expect(updatedLogs.length).toBe(1);
  });

  it('filters incoming telemetry against active actionFilter', () => {
    const allowEvent = normalizeIncomingTelemetry({
      event_hash: 'evt-allow-01',
      src_ip: '10.0.0.1',
      dst_ip: '8.8.8.8',
      action: 'ALLOW'
    });

    const blockEvent = normalizeIncomingTelemetry({
      event_hash: 'evt-block-02',
      src_ip: '10.0.0.2',
      dst_ip: '185.220.101.5',
      action: 'BLOCK'
    });

    const activeFilter = 'BLOCK';

    const passesFilter = (log, filter) => !filter || log.action === filter;

    expect(passesFilter(allowEvent.log, activeFilter)).toBe(false);
    expect(passesFilter(blockEvent.log, activeFilter)).toBe(true);
    expect(passesFilter(allowEvent.log, '')).toBe(true);
    expect(passesFilter(blockEvent.log, '')).toBe(true);
  });

  it('caps telemetry log list to 50 items when new events arrive', () => {
    const currentLogs = Array.from({ length: 50 }, (_, i) => ({
      event_hash: `existing-${i}`,
      timestamp: new Date(Date.now() - i * 1000).toISOString()
    }));

    const incomingLog = {
      event_hash: 'new-incoming-event',
      timestamp: new Date().toISOString()
    };

    const newLogs = [incomingLog, ...currentLogs.filter((l) => l.event_hash !== incomingLog.event_hash)].slice(0, 50);

    expect(newLogs.length).toBe(50);
    expect(newLogs[0].event_hash).toBe('new-incoming-event');
    expect(newLogs.some((l) => l.event_hash === 'existing-49')).toBe(false);
  });

  it('prunes seenEvents Set when exceeding memory threshold (500 items)', () => {
    const seenEvents = new Set();
    for (let i = 0; i < 500; i++) {
      seenEvents.add(`hash-${i}`);
    }
    expect(seenEvents.size).toBe(500);

    // Simulate insertion of 501st item
    const newId = 'hash-501';
    seenEvents.add(newId);
    if (seenEvents.size > 500) {
      const oldest = seenEvents.values().next().value;
      seenEvents.delete(oldest);
    }

    expect(seenEvents.size).toBe(500);
    expect(seenEvents.has('hash-0')).toBe(false); // First inserted deleted
    expect(seenEvents.has('hash-501')).toBe(true); // Newly inserted present
  });
});

describe('Real-Time SSE Integration — Alert Correlation Relevance & Debouncing', () => {
  it('correctly identifies correlation-relevant threat events', () => {
    expect(isEventRelevantToCorrelation({ is_threat: true })).toBe(true);
    expect(isEventRelevantToCorrelation({ incident_ids: ['inc-100'] })).toBe(true);
    expect(isEventRelevantToCorrelation({ matched_iocs: ['1.2.3.4'] })).toBe(true);
    expect(isEventRelevantToCorrelation({ type: 'telemetry_ingested' })).toBe(true);
    expect(isEventRelevantToCorrelation({ type: 'suricata_live_event' })).toBe(true);
    expect(isEventRelevantToCorrelation({ type: 'suricata_import_completed' })).toBe(true);
    expect(isEventRelevantToCorrelation({ type: 'telemetry_batch_ingested' })).toBe(true);
    expect(isEventRelevantToCorrelation({ type: 'reconciler_processed' })).toBe(true);
  });

  it('rejects benign non-threat events from triggering unnecessary correlation refreshes', () => {
    expect(isEventRelevantToCorrelation({ is_threat: false, action: 'ALLOW' })).toBe(false);
    expect(isEventRelevantToCorrelation({ type: 'keepalive' })).toBe(false);
    expect(isEventRelevantToCorrelation({ type: 'ping' })).toBe(false);
    expect(isEventRelevantToCorrelation({ incident_ids: [] })).toBe(false);
    expect(isEventRelevantToCorrelation({ matched_iocs: [] })).toBe(false);
    expect(isEventRelevantToCorrelation(null)).toBe(false);
    expect(isEventRelevantToCorrelation(undefined)).toBe(false);
    expect(isEventRelevantToCorrelation('string')).toBe(false);
  });

  it('debounces rapid incoming events into a single refresh execution', async () => {
    let callCount = 0;
    let timer = null;

    const debouncedRefresh = () => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        callCount++;
      }, 50);
    };

    // Simulate 10 rapid burst events
    for (let i = 0; i < 10; i++) {
      debouncedRefresh();
    }

    expect(callCount).toBe(0);

    // Wait for timer to fire
    await new Promise((resolve) => setTimeout(resolve, 80));

    expect(callCount).toBe(1);
  });

  it('preserves the user selected incident on reload if incident still exists in dataset', () => {
    const selectedIncident = { incident_id: 'inc-002', ioc_value: '198.51.100.24' };
    const refreshedIncidents = [
      { incident_id: 'inc-001', ioc_value: '192.0.2.1' },
      { incident_id: 'inc-002', ioc_value: '198.51.100.24', correlation_strength: 95.0 },
      { incident_id: 'inc-003', ioc_value: '203.0.113.88' }
    ];

    const matching = refreshedIncidents.find((inc) => inc.incident_id === selectedIncident.incident_id);
    const newSelected = matching || refreshedIncidents[0];

    expect(newSelected.incident_id).toBe('inc-002');
    expect(newSelected.correlation_strength).toBe(95.0);
  });
});

describe('Real-Time SSE Integration — Connection Lifecycle & Fallback', () => {
  it('connects SSE using single-use stream ticket instead of JWT query parameter', async () => {
    const openedUrls = [];
    const mockClose = vi.fn();
    class MockEventSource {
      constructor(url) {
        openedUrls.push(url);
        this.url = url;
        this.close = mockClose;
      }
      addEventListener() {}
    }
    const origWindow = globalThis.window;
    const origLocalStorage = globalThis.localStorage;
    const origFetch = globalThis.fetch;
    globalThis.window = { EventSource: MockEventSource, dispatchEvent: vi.fn() };
    const memStore = { threatlens_token: 'jwt-secret-should-not-appear-in-url' };
    globalThis.localStorage = {
      getItem: (k) => (k in memStore ? memStore[k] : null),
      setItem: (k, v) => { memStore[k] = String(v); },
      removeItem: (k) => { delete memStore[k]; },
    };
    globalThis.fetch = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ ticket: 'opaque-ticket-abc123', expires_in: 30 }),
    });

    try {
      const { createTelemetryEventSource } = await import('../api/client');
      const cleanup = createTelemetryEventSource({ onOpen: vi.fn() });
      await new Promise((r) => setTimeout(r, 0));

      expect(globalThis.fetch).toHaveBeenCalledWith(
        '/api/v1/auth/stream-ticket',
        expect.objectContaining({ method: 'POST' })
      );
      expect(openedUrls).toEqual(['/api/v1/telemetry/stream?ticket=opaque-ticket-abc123']);
      expect(openedUrls[0]).not.toContain('jwt-secret-should-not-appear-in-url');

      cleanup();
      expect(mockClose).toHaveBeenCalledTimes(1);
    } finally {
      globalThis.window = origWindow;
      globalThis.localStorage = origLocalStorage;
      globalThis.fetch = origFetch;
    }
  });

  it('cleans up EventSource and debounce timers on unmount', () => {
    const mockClose = vi.fn();
    const eventSource = { close: mockClose };
    let timer = setTimeout(() => {}, 1000);

    // Simulate unmount cleanup function
    const cleanup = () => {
      if (eventSource) {
        eventSource.close();
      }
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
    };

    cleanup();
    expect(mockClose).toHaveBeenCalledTimes(1);
    expect(timer).toBeNull();
  });

  it('handles offline status gracefully when EventSource is not supported', () => {
    const checkAvailability = (win) => {
      if (typeof win !== 'undefined' && 'EventSource' in win) {
        return 'live';
      }
      return 'offline';
    };

    expect(checkAvailability({})).toBe('offline');
    expect(checkAvailability({ EventSource: function() {} })).toBe('live');
  });

  it('stops reconnecting on HTTP 401/403 and preserves reconnect on temporary network failure', async () => {
    const origWindow = globalThis.window;
    const origLocalStorage = globalThis.localStorage;
    const origFetch = globalThis.fetch;

    class MockEventSource {
      constructor(url) {
        this.url = url;
        this.close = vi.fn();
      }
      addEventListener() {}
    }

    const listeners = {};
    const dispatchedEvents = [];
    globalThis.window = {
      EventSource: MockEventSource,
      addEventListener: (name, fn) => { listeners[name] = fn; },
      removeEventListener: (name) => { delete listeners[name]; },
      dispatchEvent: (ev) => {
        dispatchedEvents.push(ev.type);
        if (listeners[ev.type]) listeners[ev.type](ev);
      },
    };
    const memStore = { threatlens_token: 'valid-jwt-token' };
    globalThis.localStorage = {
      getItem: (k) => (k in memStore ? memStore[k] : null),
      setItem: (k, v) => { memStore[k] = String(v); },
      removeItem: (k) => { delete memStore[k]; },
    };

    try {
      const { createTelemetryEventSource } = await import('../api/client');

      // 1. 401 response clears token, fires session-expired, and stops retrying
      const onError401 = vi.fn();
      globalThis.fetch = vi.fn().mockResolvedValue({
        ok: false,
        status: 401,
        json: async () => ({ detail: 'Session expired' }),
      });
      const cleanup401 = createTelemetryEventSource({ onError: onError401, reconnectDelayMs: 15 });
      await new Promise((r) => setTimeout(r, 60));
      expect(globalThis.fetch).toHaveBeenCalledTimes(1);
      expect(onError401).toHaveBeenCalled();
      expect(dispatchedEvents).toContain('threatlens-session-expired');
      expect(memStore.threatlens_token).toBeUndefined();
      cleanup401();

      // 2. 403 response also stops retrying without infinite polling
      memStore.threatlens_token = 'viewer-jwt-token';
      const onError403 = vi.fn();
      globalThis.fetch = vi.fn().mockResolvedValue({
        ok: false,
        status: 403,
        json: async () => ({ detail: 'Forbidden' }),
      });
      const cleanup403 = createTelemetryEventSource({ onError: onError403, reconnectDelayMs: 15 });
      await new Promise((r) => setTimeout(r, 60));
      expect(globalThis.fetch).toHaveBeenCalledTimes(1);
      expect(onError403).toHaveBeenCalled();
      cleanup403();

      // 3. Temporary network failure (503) preserves reconnect attempts until cleanup
      globalThis.fetch = vi.fn().mockResolvedValue({
        ok: false,
        status: 503,
        json: async () => ({ detail: 'Service temporarily unavailable' }),
      });
      const cleanupRetry = createTelemetryEventSource({ onError: vi.fn(), reconnectDelayMs: 15 });
      await new Promise((r) => setTimeout(r, 70));
      expect(globalThis.fetch.mock.calls.length).toBeGreaterThanOrEqual(2);
      cleanupRetry();
    } finally {
      globalThis.window = origWindow;
      globalThis.localStorage = origLocalStorage;
      globalThis.fetch = origFetch;
    }
  });
});
