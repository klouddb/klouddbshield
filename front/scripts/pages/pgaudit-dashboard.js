import {
  getPgauditSummary,
  getPgauditReadiness,
  getPgauditSettings,
  putPgauditSettings,
} from '../api/services/pgaudit.js';
import { PGAUDIT_REPORTS } from '../pgaudit/pgaudit-reports.js';
import {
  PGAUDIT_DEFAULT_TIMEZONE,
  PGAUDIT_TIMEZONES,
  defaultIstRange,
  formatIstRange,
  getPgauditTimezone,
  setPgauditTimezone,
  timezoneShortLabel,
} from '../pgaudit/pgaudit-ist.js';
import { createPgauditReportPanel } from '../components/pgaudit-report-panel.js';
import { createIstDateDropdown } from '../components/pgaudit-date-dropdown.js';

let initialized = false;
let activeTab = 'readiness';
let hostScope = '';
let range = defaultIstRange(10);
const reportTables = {};
let fromPicker = null;
let toPicker = null;

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatTs(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('en-IN', { timeZone: getPgauditTimezone() });
}

function timezoneOptions(selected) {
  const zones = PGAUDIT_TIMEZONES.includes(selected) ? PGAUDIT_TIMEZONES : [selected, ...PGAUDIT_TIMEZONES];
  return zones.map((zone) => {
    const label = zone === 'Asia/Kolkata' ? 'Asia/Kolkata (IST)' : zone;
    const sel = zone === selected ? ' selected' : '';
    return `<option value="${escapeHtml(zone)}"${sel}>${escapeHtml(label)}</option>`;
  }).join('');
}

function syncTimezoneChrome() {
  const timezone = getPgauditTimezone();
  const label = timezoneShortLabel(timezone);
  const select = document.getElementById('pgaudit-timezone');
  if (select) {
    select.innerHTML = timezoneOptions(timezone);
    select.value = timezone;
  }
  const subtitle = document.getElementById('pgaudit-timezone-subtitle');
  if (subtitle) {
    subtitle.textContent = `Daily summaries on main-server · full SQL stays on the database host · times in ${label}`;
  }
  const rangeLabel = document.getElementById('pgaudit-range-label');
  if (rangeLabel) rangeLabel.textContent = `Date range (${label})`;
  const rangeGroup = document.querySelector('.pgaudit-date-range');
  if (rangeGroup) rangeGroup.setAttribute('aria-label', `Date range in ${label}`);
}

async function loadSavedTimezone() {
  try {
    const settings = await getPgauditSettings();
    setPgauditTimezone(settings?.timezone || PGAUDIT_DEFAULT_TIMEZONE);
  } catch {
    setPgauditTimezone(PGAUDIT_DEFAULT_TIMEZONE);
  }
  syncTimezoneChrome();
}

async function onTimezoneChange() {
  const select = document.getElementById('pgaudit-timezone');
  const next = select?.value || PGAUDIT_DEFAULT_TIMEZONE;
  try {
    const saved = await putPgauditSettings({ timezone: next });
    setPgauditTimezone(saved?.timezone || next);
  } catch (err) {
    syncTimezoneChrome();
    window.alert(err?.message || 'Failed to save timezone');
    return;
  }
  range = defaultIstRange(10);
  syncTimezoneChrome();
  applyRangeToDom();
  applyDashboardScope();
}

function formatAnalyzerLag(seconds) {
  if (seconds === null || seconds === undefined || Number.isNaN(Number(seconds))) {
    return '—';
  }
  let s = Math.floor(Number(seconds));
  if (s < 0) s = 0;
  if (s < 60) return s + 's';
  const hours = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  if (hours > 0) {
    return mins > 0 ? hours + 'h ' + mins + 'm' : hours + 'h';
  }
  return secs > 0 ? mins + 'm ' + secs + 's' : mins + 'm';
}

function readinessBadge(status) {
  const s = (status || '').toLowerCase();
  if (s === 'ready') return '<span class="badge badge-success">ready</span>';
  if (s === 'error') return '<span class="badge badge-danger">error</span>';
  if (s === 'unsupported') return '<span class="badge badge-warning">unsupported</span>';
  return '<span class="badge badge-warning">not_configured</span>';
}

function updateRangeCaption() {
  const el = document.getElementById('pgaudit-range-caption');
  if (el) el.textContent = formatIstRange(range.from, range.to);
}

function applyRangeToDom() {
  fromPicker?.setValue(range.from);
  toPicker?.setValue(range.to);
  updateRangeCaption();
}

function readRangeFromDom() {
  let from = fromPicker?.getValue() || range.from;
  let to = toPicker?.getValue() || range.to;
  if (from && to && from > to) {
    const swap = from;
    from = to;
    to = swap;
    fromPicker?.setValue(from);
    toPicker?.setValue(to);
  }
  if (from) range.from = from;
  if (to) range.to = to;
  updateRangeCaption();
}

function onDatePicked() {
  readRangeFromDom();
}

function mountDatePickers() {
  fromPicker = createIstDateDropdown(document.getElementById('pgaudit-from-picker'), {
    label: 'From',
    value: range.from,
    onChange: onDatePicked,
  });
  toPicker = createIstDateDropdown(document.getElementById('pgaudit-to-picker'), {
    label: 'To',
    value: range.to,
    onChange: onDatePicked,
  });
}

function showTab(tabId) {
  activeTab = tabId;
  document.querySelectorAll('.pgaudit-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.getAttribute('data-tab') === tabId);
  });
  document.querySelectorAll('.pgaudit-tab-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.getAttribute('data-panel') === tabId);
  });
  if (tabId === 'readiness') {
    void loadReadinessPanel();
  } else {
    const table = reportTables[tabId];
    if (table?.refresh) void table.refresh();
  }
}

async function loadSummaryStats() {
  try {
    const summary = await getPgauditSummary({
      host: hostScope || undefined,
      from: range.from,
      to: range.to,
    });
    const set = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    };
    if (!summary?.available) {
      set('pgaudit-stat-total', '—');
      set('pgaudit-stat-privileged', '—');
      set('pgaudit-stat-role', '—');
      set('pgaudit-stat-schema', '—');
      set('pgaudit-stat-pii', '—');
      return;
    }
    set('pgaudit-stat-total', String(summary.total_events ?? 0));
    let priv = 0;
    let role = 0;
    let schema = 0;
    let pii = 0;
    (summary.hosts || []).forEach((h) => {
      priv += h.privileged_count || 0;
      role += h.role_change_count || 0;
      schema += h.schema_change_count || 0;
      pii += h.pii_access_count || 0;
    });
    set('pgaudit-stat-privileged', String(priv));
    set('pgaudit-stat-role', String(role));
    set('pgaudit-stat-schema', String(schema));
    set('pgaudit-stat-pii', String(pii));
  } catch {
    /* summary optional on readiness tab */
  }
}

async function loadReadinessPanel() {
  const tbody = document.getElementById('pgaudit-readiness-tbody');
  const note = document.getElementById('pgaudit-readiness-note');
  if (!tbody) return;

  tbody.innerHTML = '<tr><td colspan="7" class="pgaudit-empty">Loading…</td></tr>';
  try {
    const data = await getPgauditReadiness(hostScope || undefined);
    if (note) {
      note.textContent = data?.note || data?.message || '';
    }
    await loadSummaryStats();

    if (!data?.available) {
      tbody.innerHTML = `<tr><td colspan="7" class="pgaudit-empty">${escapeHtml(data?.message || 'PgAudit not configured')}</td></tr>`;
      return;
    }
    const hosts = data.hosts || [];
    if (!hosts.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="pgaudit-empty">No sync state recorded yet.</td></tr>';
      return;
    }
    tbody.innerHTML = hosts.map((row) => `
      <tr>
        <td>${escapeHtml(row.host)}</td>
        <td>${readinessBadge(row.readiness_status)}</td>
        <td>${row.collector_sync_ok ? '<span class="badge badge-success">ok</span>' : '<span class="badge badge-warning">pending</span>'}</td>
        <td>${escapeHtml(formatTs(row.last_successful_collector_sync))}</td>
        <td>${escapeHtml(formatTs(row.last_collected_event_timestamp))}</td>
        <td>${escapeHtml(formatAnalyzerLag(row.analyzer_lag_seconds))}</td>
        <td class="pgaudit-readiness-msg">${escapeHtml(row.message || '')}</td>
      </tr>
    `).join('');
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="7" class="pgaudit-empty">${escapeHtml(err?.message || 'Failed to load')}</td></tr>`;
  }
}

function mountReportTables() {
  PGAUDIT_REPORTS.forEach((def) => {
    const mountId = `pgaudit-report-${def.id}`;
    const el = document.getElementById(mountId);
    if (!el) return;
    reportTables[def.id] = createPgauditReportPanel(el, def);
  });
}

function applyDashboardScope() {
  const hostInput = document.getElementById('pgaudit-host-filter');
  hostScope = (hostInput?.value || '').trim();
  readRangeFromDom();
  Object.values(reportTables).forEach((t) => {
    if (t?.setScope) void t.setScope({ host: hostScope, from: range.from, to: range.to });
  });
  if (activeTab === 'readiness') void loadReadinessPanel();
}

function bindChrome() {
  document.querySelectorAll('.pgaudit-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      const tab = btn.getAttribute('data-tab');
      if (tab) showTab(tab);
    });
  });

  document.getElementById('pgaudit-host-apply')?.addEventListener('click', () => {
    applyDashboardScope();
  });
  document.getElementById('pgaudit-host-filter')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      applyDashboardScope();
    }
  });
  document.getElementById('pgaudit-timezone')?.addEventListener('change', () => {
    void onTimezoneChange();
  });
}

export async function initPgauditDashboardPage() {
  if (initialized) {
    if (activeTab === 'readiness') await loadReadinessPanel();
    else {
      const table = reportTables[activeTab];
      if (table?.refresh) await table.refresh();
    }
    return;
  }
  initialized = true;
  await loadSavedTimezone();
  range = defaultIstRange(10);
  mountDatePickers();
  applyRangeToDom();
  mountReportTables();
  bindChrome();
  applyDashboardScope();
  showTab('readiness');
}
