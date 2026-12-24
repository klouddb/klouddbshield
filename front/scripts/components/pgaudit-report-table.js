import { mountTablePagination } from '../utils/pagination.js';
import { putPgauditApproval } from '../api/services/pgaudit.js';
import { PGAUDIT_APPROVAL_STATUSES } from '../pgaudit/pgaudit-reports.js';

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
  return d.toLocaleString();
}

const ENDPOINT_FETCHERS = {
  privilegedActivity: null,
  roleChanges: null,
  schemaChanges: null,
};

const COL_COUNT = 8;

/**
 * Register API fetch functions from pgaudit service module.
 */
export function registerPgauditFetchers(fns) {
  ENDPOINT_FETCHERS.privilegedActivity = fns.privilegedActivity;
  ENDPOINT_FETCHERS.roleChanges = fns.roleChanges;
  ENDPOINT_FETCHERS.schemaChanges = fns.schemaChanges;
}

function approvalBadge(status) {
  const s = (status || '').trim().toLowerCase();
  if (s === 'approved') return '<span class="badge badge-success">approved</span>';
  if (s === 'pending') return '<span class="badge badge-warning">pending</span>';
  if (s === 'not_required') return '<span class="badge badge-info">not required</span>';
  return '<span class="badge pgaudit-approval-none">—</span>';
}

function approvalSelectOptions(current) {
  const cur = (current || '').trim().toLowerCase();
  return PGAUDIT_APPROVAL_STATUSES.map((opt) => {
    const sel = opt.value === cur ? ' selected' : '';
    return `<option value="${escapeHtml(opt.value)}"${sel}>${escapeHtml(opt.label)}</option>`;
  }).join('');
}

function renderApprovalCell(row, inFlight, errorMsg) {
  const eventId = escapeHtml(row.event_id);
  const current = row.approval?.status || '';
  const disabled = inFlight ? ' disabled' : '';
  const errHtml = errorMsg
    ? `<div class="pgaudit-approval-error" role="alert">${escapeHtml(errorMsg)}</div>`
    : '';
  return `
    <td class="pgaudit-approval-cell" data-event-id="${eventId}">
      <div class="pgaudit-approval-stack">
        <div class="pgaudit-approval-display">${approvalBadge(current)}</div>
        <div class="pgaudit-approval-controls">
          <select class="pgaudit-approval-select" data-event-id="${eventId}" aria-label="Approval status for ${eventId}"${disabled}>
            ${approvalSelectOptions(current)}
          </select>
          <button type="button" class="btn btn-secondary btn-sm pgaudit-approval-save" data-action="approval-save" data-event-id="${eventId}"${disabled}>
            ${inFlight ? 'Saving…' : 'Save'}
          </button>
        </div>
        ${errHtml}
      </div>
    </td>
  `;
}

/**
 * Server-side PgAudit report table (filters and pagination hit main-server APIs).
 */
export function createPgauditReportTable(rootEl, reportDef) {
  if (!rootEl || !reportDef) return { refresh: async () => {} };

  const state = {
    page: 1,
    pageSize: 50,
    filters: {
      host: '',
      user: '',
      database: '',
      action: '',
      object: '',
      search: '',
      from: '',
      to: '',
      sort: 'timestamp',
      order: 'desc',
    },
    loading: false,
    cachedResponse: null,
    approvalInFlight: new Set(),
    approvalErrors: {},
  };

  rootEl.innerHTML = `
    <div class="pgaudit-report-panel panel">
      <div class="pgaudit-report-filters">
        <div class="pgaudit-filters-grid">
          <label><span>Host</span><input type="text" data-filter="host" placeholder="exact host" /></label>
          <label><span>User</span><input type="text" data-filter="user" placeholder="exact user" /></label>
          <label><span>Database</span><input type="text" data-filter="database" placeholder="exact database" /></label>
          <label><span>Action</span><input type="text" data-filter="action" placeholder="exact action" /></label>
          <label><span>Object</span><input type="text" data-filter="object" placeholder="substring" /></label>
          <label><span>From</span><input type="text" data-filter="from" placeholder="2026-08-24T00:00:00Z" /></label>
          <label><span>To</span><input type="text" data-filter="to" placeholder="2026-08-24T23:59:59Z" /></label>
          <label class="pgaudit-filter-search"><span>Search</span><input type="search" data-filter="search" placeholder="user, database, object, statement" /></label>
        </div>
        <div class="pgaudit-filter-actions">
          <button type="button" class="btn btn-primary" data-action="apply">Apply filters</button>
          <button type="button" class="btn btn-secondary" data-action="reset">Reset</button>
        </div>
      </div>
      <div class="pgaudit-report-toolbar">
        <p class="pgaudit-report-hint" data-role="hint">Loading…</p>
      </div>
      <div class="pgaudit-report-table-wrap">
        <table class="pgaudit-report-table">
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>User</th>
              <th>Host</th>
              <th>Database</th>
              <th>Action</th>
              <th>Object</th>
              <th>Statement</th>
              <th>Approval</th>
            </tr>
          </thead>
          <tbody data-role="tbody">
            <tr><td colspan="${COL_COUNT}" class="pgaudit-empty">Loading…</td></tr>
          </tbody>
        </table>
      </div>
      <div class="table-pagination pgaudit-report-pagination" data-role="pagination" hidden></div>
    </div>
  `;

  const tbody = rootEl.querySelector('[data-role="tbody"]');
  const hint = rootEl.querySelector('[data-role="hint"]');
  const pagerEl = rootEl.querySelector('[data-role="pagination"]');

  function readFiltersFromDom() {
    rootEl.querySelectorAll('[data-filter]').forEach((el) => {
      const key = el.getAttribute('data-filter');
      if (key) state.filters[key] = el.value.trim();
    });
  }

  function applyFiltersToDom() {
    rootEl.querySelectorAll('[data-filter]').forEach((el) => {
      const key = el.getAttribute('data-filter');
      if (key && state.filters[key] !== undefined) el.value = state.filters[key];
    });
  }

  function renderRow(row) {
    const inFlight = state.approvalInFlight.has(row.event_id);
    const err = state.approvalErrors[row.event_id];
    const action = escapeHtml(row.action || '—');
    return `
      <tr data-event-id="${escapeHtml(row.event_id)}">
        <td class="pgaudit-col-time">${escapeHtml(formatTs(row.timestamp))}</td>
        <td class="pgaudit-col-user">${escapeHtml(row.user)}</td>
        <td>${escapeHtml(row.host)}</td>
        <td>${row.database_unavailable ? '<span class="badge badge-warning">unavailable</span>' : escapeHtml(row.database || '—')}</td>
        <td><span class="pgaudit-action-chip">${action}</span></td>
        <td class="pgaudit-col-object">${escapeHtml(row.object || '—')}</td>
        <td class="pgaudit-statement">${escapeHtml(row.statement || '')}</td>
        ${renderApprovalCell(row, inFlight, err)}
      </tr>
    `;
  }

  function renderResponse(data, { skipCache } = {}) {
    if (!skipCache) {
      state.cachedResponse = data;
    }
    const items = data?.items || [];
    const total = data?.total ?? items.length;
    const page = data?.page ?? state.page;
    const pageSize = data?.page_size ?? state.pageSize;
    state.page = page;
    state.pageSize = pageSize;

    if (hint) {
      if (!data?.available) {
        hint.textContent = data?.message || 'PgAudit collection not configured for this host.';
      } else {
        hint.textContent = `${total} event${total === 1 ? '' : 's'} · server-side filters · page ${page}`;
      }
    }

    if (!tbody) return;
    if (!data?.available) {
      tbody.innerHTML = `<tr><td colspan="${COL_COUNT}" class="pgaudit-empty">${escapeHtml(data?.message || 'Not configured')}</td></tr>`;
      mountTablePagination(pagerEl, {
        page: 1, totalPages: 1, total: 0, start: 0, end: 0, pageSize,
        onPage: () => {},
      });
      return;
    }

    if (!items.length) {
      tbody.innerHTML = `<tr><td colspan="${COL_COUNT}" class="pgaudit-empty">No matching events.</td></tr>`;
    } else {
      tbody.innerHTML = items.map((row) => renderRow(row)).join('');
    }

    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const start = total ? (page - 1) * pageSize + 1 : 0;
    const end = Math.min(page * pageSize, total);
    mountTablePagination(pagerEl, {
      page,
      totalPages,
      total,
      start,
      end,
      pageSize,
      pageSizes: [25, 50, 100, 200],
      maxButtons: 5,
      onPage: (p) => {
        state.page = p;
        void load();
      },
      onPageSize: (size) => {
        state.pageSize = size;
        state.page = 1;
        void load();
      },
    });
  }

  async function load() {
    const fetcher = ENDPOINT_FETCHERS[reportDef.endpointKey];
    if (!fetcher) {
      if (hint) hint.textContent = 'Report fetcher not registered.';
      return;
    }
    state.loading = true;
    state.approvalErrors = {};
    if (hint) hint.textContent = 'Loading…';
    try {
      const payload = {
        ...state.filters,
        page: state.page,
        page_size: state.pageSize,
        report_class: reportDef.reportClass,
      };
      const data = await fetcher(payload);
      renderResponse(data);
    } catch (err) {
      const status = err?.status;
      if (status === 503) {
        renderResponse({
          available: false,
          items: [],
          total: 0,
          page: state.page,
          page_size: state.pageSize,
          message: err.message || 'PgAudit collection not configured.',
        });
        return;
      }
      if (hint) hint.textContent = err?.message || 'Failed to load report';
      if (tbody) {
        tbody.innerHTML = `<tr><td colspan="${COL_COUNT}" class="pgaudit-empty">${escapeHtml(err?.message || 'Error')}</td></tr>`;
      }
    } finally {
      state.loading = false;
    }
  }

  async function saveApproval(eventId) {
    const id = String(eventId || '').trim();
    if (!id || state.approvalInFlight.has(id)) return;

    let select = null;
    rootEl.querySelectorAll('tbody tr[data-event-id]').forEach((row) => {
      if (row.getAttribute('data-event-id') === id) {
        select = row.querySelector('.pgaudit-approval-select');
      }
    });
    const status = select?.value?.trim();
    if (!status) {
      state.approvalErrors[id] = 'Select a status before saving.';
      if (state.cachedResponse) renderResponse(state.cachedResponse, { skipCache: true });
      return;
    }

    const allowed = PGAUDIT_APPROVAL_STATUSES.some((s) => s.value === status);
    if (!allowed) {
      state.approvalErrors[id] = 'Invalid approval status.';
      if (state.cachedResponse) renderResponse(state.cachedResponse, { skipCache: true });
      return;
    }

    state.approvalInFlight.add(id);
    delete state.approvalErrors[id];
    if (state.cachedResponse) renderResponse(state.cachedResponse, { skipCache: true });

    try {
      const result = await putPgauditApproval(id, { status });
      if (!state.cachedResponse?.items) {
        await load();
        return;
      }
      const idx = state.cachedResponse.items.findIndex((row) => row.event_id === id);
      if (idx >= 0) {
        state.cachedResponse.items[idx] = {
          ...state.cachedResponse.items[idx],
          approval: result.approval || { status },
        };
      }
    } catch (err) {
      const statusCode = err?.status;
      if (statusCode === 404) {
        state.approvalErrors[id] = 'Event not found (404).';
      } else if (statusCode === 400) {
        state.approvalErrors[id] = err.message || 'Invalid approval request (400).';
      } else {
        state.approvalErrors[id] = err?.message || 'Approval update failed.';
      }
    } finally {
      state.approvalInFlight.delete(id);
      if (state.cachedResponse) renderResponse(state.cachedResponse, { skipCache: true });
    }
  }

  rootEl.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-action="approval-save"]');
    if (!btn || !rootEl.contains(btn)) return;
    const eventId = btn.getAttribute('data-event-id');
    if (eventId) void saveApproval(eventId);
  });

  rootEl.querySelector('[data-action="apply"]')?.addEventListener('click', () => {
    readFiltersFromDom();
    state.page = 1;
    void load();
  });
  rootEl.querySelector('[data-action="reset"]')?.addEventListener('click', () => {
    state.filters = {
      host: '', user: '', database: '', action: '', object: '', search: '', from: '', to: '',
      sort: 'timestamp', order: 'desc',
    };
    state.page = 1;
    applyFiltersToDom();
    void load();
  });
  rootEl.querySelector('[data-filter="search"]')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      readFiltersFromDom();
      state.page = 1;
      void load();
    }
  });

  void load();

  return {
    refresh: load,
    setHost: (host) => {
      state.filters.host = host || '';
      applyFiltersToDom();
      state.page = 1;
      return load();
    },
  };
}
