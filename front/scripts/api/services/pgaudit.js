import { API_CONFIG } from '../config.js';
import { apiFetch } from '../client.js';

function buildQuery(filters = {}) {
  const params = new URLSearchParams();
  const set = (key, val) => {
    if (val !== undefined && val !== null && String(val).trim() !== '') {
      params.set(key, String(val).trim());
    }
  };
  set('host', filters.host);
  set('user', filters.user);
  set('action', filters.action);
  set('database', filters.database);
  set('object', filters.object);
  set('report_class', filters.report_class);
  set('from', filters.from);
  set('to', filters.to);
  set('search', filters.search);
  set('sort', filters.sort);
  set('order', filters.order);
  if (filters.page) params.set('page', String(filters.page));
  if (filters.page_size) params.set('page_size', String(filters.page_size));
  if (filters.details_page) params.set('details_page', String(filters.details_page));
  if (filters.details_page_size) params.set('details_page_size', String(filters.details_page_size));
  const q = params.toString();
  return q ? `?${q}` : '';
}

export async function getPgauditSettings() {
  return apiFetch(API_CONFIG.endpoints.pgauditSettings);
}

export async function putPgauditSettings(payload) {
  return apiFetch(API_CONFIG.endpoints.pgauditSettings, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function getPgauditSummary(filters = {}) {
  const params = new URLSearchParams();
  const host = filters.host;
  if (host !== undefined && host !== null && String(host).trim() !== '') {
    params.set('host', String(host).trim());
  }
  if (filters.from) params.set('from', String(filters.from).trim());
  if (filters.to) params.set('to', String(filters.to).trim());
  const q = params.toString();
  return apiFetch(`${API_CONFIG.endpoints.pgauditSummary}${q ? `?${q}` : ''}`);
}

export async function getPgauditReadiness(host) {
  const q = host ? `?host=${encodeURIComponent(host)}` : '';
  return apiFetch(`${API_CONFIG.endpoints.pgauditReadiness}${q}`);
}

export async function getPgauditPrivilegedActivity(filters = {}) {
  return apiFetch(`${API_CONFIG.endpoints.pgauditPrivilegedActivity}${buildQuery(filters)}`);
}

export async function getPgauditRoleChanges(filters = {}) {
  return apiFetch(`${API_CONFIG.endpoints.pgauditRoleChanges}${buildQuery(filters)}`);
}

export async function getPgauditSchemaChanges(filters = {}) {
  return apiFetch(`${API_CONFIG.endpoints.pgauditSchemaChanges}${buildQuery(filters)}`);
}

export async function getPgauditReport(filters = {}) {
  return apiFetch(`${API_CONFIG.endpoints.pgauditReport}${buildQuery({
    host: filters.host,
    report_class: filters.report_class,
    from: filters.from,
    to: filters.to,
    details_page: filters.details_page,
    details_page_size: filters.details_page_size,
  })}`);
}

export async function putPgauditDailyApproval(payload) {
  return apiFetch(API_CONFIG.endpoints.pgauditDailyApprovals, {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function getPgauditDrillDown(filters = {}) {
  const params = new URLSearchParams();
  if (filters.report_class) params.set('report_class', String(filters.report_class).trim());
  if (filters.date) params.set('date', String(filters.date).trim());
  if (filters.target_id) params.set('target_id', String(filters.target_id).trim());
  const q = params.toString();
  return apiFetch(`${API_CONFIG.endpoints.pgauditDrillDown}${q ? `?${q}` : ''}`);
}

export async function putPgauditApproval(eventId, payload) {
  return apiFetch(API_CONFIG.endpoints.pgauditApproval(eventId), {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}
