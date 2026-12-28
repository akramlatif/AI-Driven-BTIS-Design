// API Service Layer for BTIS Frontend
// Handles all communication with the Flask backend

export const PUBLIC_PREVIEW = import.meta.env?.VITE_PUBLIC_PREVIEW === 'true' && !import.meta.env?.VITE_API_URL;
export const API_BASE_URL = (import.meta.env?.VITE_API_URL || 'http://127.0.0.1:5000/api').replace(/\/$/, '');
export interface Account { id: number; username: string; email: string; role: string }
export interface Action { id: number; timestamp: string; actor: string; action: string; target: string }
export interface Overview {
  history: { day: string; peak: number | null }[]
  drift: { state: string; samples: number; features: { name: string; shift: number | null; baseline: number; current: number }[] }
  demo: boolean
  timestamp: string
  users: { total: number; active_now: number; flagged: number }
  alerts: { total: number; by_severity: Record<string, number>; by_status: Record<string, number> }
  risk: { avg_score: number; total_users: number; by_level: Record<string, number> }
  recent_activity: { id: number; username: string; action_type: string; timestamp: string; processed: boolean; is_anomalous: boolean }[]
  critical_alerts: { severity: string; title: string }[]
}
interface AlertRow {
  alert_id: string; username: string; title: string; description: string
  severity: 'low' | 'medium' | 'high' | 'critical'
  detected_at: string; status: string; risk_score: number
}
interface RiskRow {
  user: Account & { is_flagged: boolean; last_login: string | null }
  risk_score: { overall_score: number; risk_level: string; calculated_at: string }
}
export interface ModelStats {
  trained: boolean; samples?: number; trained_at?: string; user_models: number
  n_estimators?: number; contamination?: number; feature_columns: string[]
  evaluation?: { precision: number; recall: number; f1: number; tp: number; tn: number; fp: number; fn: number; samples: number }
}
export interface TimelineEntry { action_type: string; timestamp: string }


// Token management
export const getToken = (): string | null => localStorage.getItem('btis_token');
export const setToken = (token: string): void => localStorage.setItem('btis_token', token);
export const removeToken = (): void => localStorage.removeItem('btis_token');

// Base fetch wrapper with auth
async function apiFetch<T>(
  endpoint: string,
  options: RequestInit = {}
): Promise<T> {
  if (PUBLIC_PREVIEW) {
    const { previewRequest } = await import('./preview.ts');
    return previewRequest(endpoint, options) as T;
  }
  const token = getToken();

  const headers: HeadersInit = {
    'Content-Type': 'application/json',
    ...(token && { Authorization: `Bearer ${token}` }),
    ...options.headers,
  };

  const response = await fetch(`${API_BASE_URL}${endpoint}`, {
    signal: AbortSignal.timeout(30000),
    ...options,
    headers,
  });

  if (!response.ok) {
    if ((response.status === 401 || response.status === 422) && token && token === getToken() && endpoint !== '/auth/login') {
      removeToken();
      window.dispatchEvent(new Event('btis-expired'));
    }
    const error = await response.json().catch(() => ({ message: 'Request failed' }));
    throw new Error(error.message || error.error || error.msg || `HTTP ${response.status}`);
  }

  return response.json();
}

// Auth API
export const authAPI = {
  login: (username: string, password: string) =>
    apiFetch<{ access_token: string; user: Account }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),

  logout: () =>
    apiFetch<{ message: string }>('/auth/logout', { method: 'POST' }),

  verify: () =>
    apiFetch<{ valid: boolean; user: Account }>('/auth/verify'),
};

export const dashboardAPI = {
  getOverview: () => apiFetch<Overview>('/dashboard/overview'),
  getUsersAtRisk: (page = 1) => apiFetch<{ users: RiskRow[]; pagination: Pagination }>(
    '/dashboard/users-at-risk?limit=10&page=' + page),
  audit: () => apiFetch<{ actions: Action[] }>('/dashboard/audit'),
  simulate: () => apiFetch<{ new_risk_score: number; anomalies: number; logs_created: number }>(
    '/simulation/insider-threat', { method: 'POST' }),
};

interface Pagination { pages: number; total: number }
interface Filters { search?: string; severity?: string; status?: string }
export const alertsAPI = {
  getAll(page = 1, filters: Filters = {}, size = 10) {
    const query = new URLSearchParams({per_page: String(size), page: String(page)})
    for (const key of ['search', 'severity', 'status'] as const) {
      const value = filters[key]?.trim()
      if (value && (key === 'search' || value !== 'all')) query.set(key, value)
    }
    return apiFetch<{ alerts: AlertRow[]; pagination: Pagination; counts: Record<string, number>; new_count: number }>(
      '/alerts/?' + query)
  },
  acknowledge: (id: string) => apiFetch('/alerts/' + id + '/acknowledge', { method: 'POST' }),
  resolve: (id: string) => apiFetch('/alerts/' + id + '/resolve', { method: 'POST', body: '{}' }),
};

export const usersAPI = {
  flag: (id: number, flag: boolean, reason?: string) =>
    apiFetch('/users/' + id + '/flag', {
      method: 'POST', body: JSON.stringify({ is_flagged: flag, reason }),
    }),
};

export const mlAPI = {
  getStatus: () => apiFetch<{ status: ModelStats }>('/ml/status'),
  train: () => apiFetch('/ml/retrain-all', { method: 'POST' }),
};

export const behaviorAPI = {
  getTimeline: (id: number) => apiFetch<{ timeline: TimelineEntry[] }>('/behavior/timeline/' + id),
};

function displayAlert(row: AlertRow) {
  return {
    ...row, id: row.alert_id, user: row.username,
    timestamp: row.detected_at ? row.detected_at.slice(0, 19).replace('T', ' ') + ' UTC' : '',
  }
}

export async function exportRows(filters: Filters) {
  const first = await alertsAPI.getAll(1, filters, 100)
  const rows = [...first.alerts]
  for (let page = 2; page <= first.pagination.pages; page++) {
    rows.push(...(await alertsAPI.getAll(page, filters, 100)).alerts)
  }
  return rows.map(displayAlert)
}

export async function loadDashboard(page = 1, filters: Filters = {}, userPage = 1, audit = false) {
  const [overview, result, risk, model, log] = await Promise.all([
    dashboardAPI.getOverview(), alertsAPI.getAll(page, filters), dashboardAPI.getUsersAtRisk(userPage),
    mlAPI.getStatus(), audit ? dashboardAPI.audit() : Promise.resolve({actions: []}),
  ])
  return {
    overview, model: model.status, actions: log.actions,
    alerts: result.alerts.map(displayAlert), counts: result.counts, newCount: result.new_count,
    alertPages: result.pagination.pages, userPages: risk.pagination?.pages ?? 1,
    users: risk.users.map(({user, risk_score}) => ({
      ...user, risk_score: risk_score.overall_score, risk_level: risk_score.risk_level,
      last_activity: user.last_login ? user.last_login.slice(0, 16).replace('T', ' ') + ' UTC' : 'No login recorded',
    })),
  };
}

// Export to CSV utility
export function exportToCSV(data: Record<string, string | number>[], filename: string) {
  if (data.length === 0) return;

  const headers = Object.keys(data[0]);
  const csv = [
    headers.join(','),
    ...data.map(row => headers.map(h => '"' + String(row[h] ?? '').replace(/^[=+@-]/, "'$&").replaceAll('"', '""') + '"').join(','))
  ].join('\n');

  const blob = new Blob([csv], { type: 'text/csv' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
