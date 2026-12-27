const BASE_URL = '/api/v1';

export function formatApiErrorDetail(errData, status) {
  if (typeof errData?.detail === 'string' && errData.detail.trim()) {
    return errData.detail;
  }
  if (Array.isArray(errData?.detail) && errData.detail.length > 0) {
    return errData.detail
      .map((item) => {
        if (typeof item === 'string') return item;
        if (item && typeof item === 'object') {
          const loc = Array.isArray(item.loc) ? item.loc.slice(1).join('.') : '';
          return loc && item.msg ? `${loc}: ${item.msg}` : item.msg || JSON.stringify(item);
        }
        return String(item);
      })
      .join('; ');
  }
  if (errData?.detail && typeof errData.detail === 'object') {
    return errData.detail.msg || errData.detail.message || JSON.stringify(errData.detail);
  }
  return `HTTP Error ${status}`;
}

async function request(endpoint, options = {}) {
  const token = localStorage.getItem('threatlens_token');
  const headers = {
    'Content-Type': 'application/json',
    ...(token ? { 'Authorization': `Bearer ${token}` } : {}),
    ...(options.headers || {})
  };

  try {
    const res = await fetch(`${BASE_URL}${endpoint}`, {
      ...options,
      headers
    });
    if (!res.ok) {
      if (res.status === 401) {
        localStorage.removeItem('threatlens_token');
        window.dispatchEvent(new Event('threatlens-session-expired'));
      }
      const errData = await res.json().catch(() => ({}));
      const err = new Error(formatApiErrorDetail(errData, res.status));
      err.status = res.status;
      throw err;
    }
    return await res.json();
  } catch (err) {
    console.warn(`API call ${endpoint} failed:`, err.message);
    throw err;
  }
}

export const api = {
  // IOCs
  getIOCs: (params = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request(`/iocs${qs ? `?${qs}` : ''}`);
  },
  lookupIOC: (value) => request(`/iocs/lookup?value=${encodeURIComponent(value)}`),
  getIOCSummary: () => request('/iocs/summary'),
  enrichIOC: (data) => request('/iocs/enrich', { method: 'POST', body: JSON.stringify(data) }),
  syncFeeds: () => request('/iocs/sync', { method: 'POST' }),
  getSyncHistory: (limit = 20) => request(`/iocs/sync/history?limit=${limit}`),

  // Correlation
  getCorrelatedEvents: () => request('/correlation/events'),
  triggerCorrelation: () => request('/correlation/analyze', { method: 'POST' }),
  getCorrelationDetail: (id) => request(`/correlation/${id}`),

  // Risk Scoring
  calculateRisk: (data) => request('/scoring/calculate', { method: 'POST', body: JSON.stringify(data) }),
  getScoringWeights: () => request('/scoring/weights'),

  // MITRE
  getMitreMatrix: () => request('/mitre/matrix'),
  getTactics: () => request('/mitre/tactics'),

  // Telemetry
  getTelemetryLogs: (params = {}) => {
    const qs = new URLSearchParams(params).toString();
    return request(`/telemetry/logs${qs ? `?${qs}` : ''}`);
  },
  simulateTelemetry: (count = 25) => request('/telemetry/simulate', { method: 'POST', body: JSON.stringify({ count }) }),
  getAnomalies: () => request('/telemetry/anomalies'),
  getLiveSensorStatus: () => request('/telemetry/live-sensor/status'),
  startLiveSensor: (pollInterval = 3.0) => request(`/telemetry/live-sensor/start?poll_interval=${pollInterval}`, { method: 'POST' }),
  stopLiveSensor: () => request('/telemetry/live-sensor/stop', { method: 'POST' }),
  simulateLiveC2Hit: (data = {}) => request('/telemetry/live-sensor/simulate-c2-hit', { method: 'POST', body: JSON.stringify(data) }),
  importSuricata: (payload = {}) => request('/telemetry/import-suricata', {
    method: 'POST',
    body: JSON.stringify(payload)
  }),
  getSuricataCollectorStatus: () => request('/telemetry/suricata-collector/status'),
  startSuricataCollector: (data = {}) => request('/telemetry/suricata-collector/start', {
    method: 'POST',
    body: JSON.stringify(data)
  }),
  stopSuricataCollector: () => request('/telemetry/suricata-collector/stop', { method: 'POST' }),
  getAIDetectorStatus: () => request('/telemetry/ai-detector/status'),
  evaluateTelemetryWithAI: (data) => request('/telemetry/ai-detector/evaluate', {
    method: 'POST',
    body: JSON.stringify(data)
  }),

  // Evaluation
  getEvaluationBenchmark: () => request('/evaluation/benchmark'),
  getEvaluationDataset: () => request('/evaluation/dataset'),

  // Settings & System Status
  getSystemStatus: () => request('/settings/status'),
  getSchedulerStatus: () => request('/settings/scheduler'),
  updateApiKeys: (keys) => request('/settings/keys', { method: 'POST', body: JSON.stringify(keys) }),
  deleteApiKey: (provider) => request(`/settings/keys/${encodeURIComponent(provider)}`, { method: 'DELETE' }),
  resetDemoDb: () => request('/settings/reset-demo', { method: 'POST' }),

  // User Management (Admin Only)
  getUsers: () => request('/users'),
  createUser: (userData) => request('/users', { method: 'POST', body: JSON.stringify(userData) }),
  updateUserStatus: (username, data) => request(`/users/${encodeURIComponent(username)}/status`, { method: 'PATCH', body: JSON.stringify(data) }),
  deleteUser: (username) => request(`/users/${encodeURIComponent(username)}`, { method: 'DELETE' }),

  // Auth
  login: async (username, password) => {
    const formData = new URLSearchParams();
    formData.append('username', username);
    formData.append('password', password);
    const res = await fetch(`${BASE_URL}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: formData
    });
    if (!res.ok) throw new Error('Authentication failed');
    const data = await res.json();
    localStorage.setItem('threatlens_token', data.access_token);
    return data;
  },
  getCurrentUser: () => request('/auth/me'),
  getStreamTicket: () => request('/auth/stream-ticket', { method: 'POST' }),
  logout: () => request('/auth/logout', { method: 'POST' }),
  changePassword: (data) => request('/auth/change-password', { method: 'POST', body: JSON.stringify(data) })
};

export function createTelemetryEventSource({
  onOpen,
  onConnected,
  onTelemetry,
  onError,
  onUnsupported,
  reconnectDelayMs = 3000,
} = {}) {
  if (typeof window === 'undefined' || !('EventSource' in window)) {
    onUnsupported?.();
    return () => {};
  }

  let disposed = false;
  let activeEs = null;
  let reconnectTimer = null;

  const stopAll = () => {
    disposed = true;
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (activeEs) {
      activeEs.close();
      activeEs = null;
    }
  };

  const handleSessionExpired = () => {
    stopAll();
    onError?.();
  };

  if (typeof window.addEventListener === 'function') {
    window.addEventListener('threatlens-session-expired', handleSessionExpired);
  }

  const scheduleReconnect = () => {
    if (disposed || reconnectTimer !== null) return;
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connect();
    }, reconnectDelayMs);
  };

  const connect = async () => {
    if (disposed) return;
    if (typeof localStorage !== 'undefined' && !localStorage.getItem('threatlens_token')) {
      stopAll();
      onError?.();
      return;
    }
    try {
      const { ticket } = await api.getStreamTicket();
      if (disposed || !ticket) return;
      const streamUrl = `${BASE_URL}/telemetry/stream?ticket=${encodeURIComponent(ticket)}`;
      const EventSourceCtor = window.EventSource;
      const es = new EventSourceCtor(streamUrl);
      activeEs = es;

      es.onopen = () => {
        if (!disposed) onOpen?.();
      };

      es.addEventListener('connected', (e) => {
        if (!disposed) onConnected?.(e);
      });

      es.addEventListener('telemetry', (e) => {
        if (!disposed) onTelemetry?.(e);
      });

      es.onerror = () => {
        es.close();
        if (activeEs === es) activeEs = null;
        if (!disposed) {
          onError?.();
          if (typeof localStorage !== 'undefined' && !localStorage.getItem('threatlens_token')) {
            stopAll();
            return;
          }
          scheduleReconnect();
        }
      };
    } catch (err) {
      if (!disposed) {
        onError?.();
        if (err?.status === 401 || err?.status === 403 || (typeof localStorage !== 'undefined' && !localStorage.getItem('threatlens_token'))) {
          stopAll();
          return;
        }
        scheduleReconnect();
      }
    }
  };

  connect();

  return () => {
    stopAll();
    if (typeof window.removeEventListener === 'function') {
      window.removeEventListener('threatlens-session-expired', handleSessionExpired);
    }
  };
}

export function formatSyncNotice(res) {
  const outcome = res?.status || 'success';
  const count = res?.indicators_updated ?? ((res?.inserted_count ?? 0) + (res?.updated_count ?? 0));
  if (outcome === 'failed') {
    return { type: 'error', text: `Sync failed (${count} updated)` };
  }
  if (outcome === 'partial_success') {
    return { type: 'warning', text: `Partial sync (${count} updated)` };
  }
  if (outcome === 'no_eligible_providers') {
    return { type: 'warning', text: 'No eligible bulk feeds' };
  }
  return { type: 'success', text: `Synced (${count} updated)` };
}
