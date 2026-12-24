import { getPgauditReport, putPgauditDailyApproval, getPgauditDrillDown } from '../api/services/pgaudit.js';
import { mountTablePagination } from '../utils/pagination.js';
import { PGAUDIT_APPROVAL_STATUSES } from '../pgaudit/pgaudit-reports.js';
import { defaultIstRange, formatIstDisplay, formatIstRange, getPgauditTimezone, timezoneShortLabel } from '../pgaudit/pgaudit-ist.js';

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function approvalOptions(current) {
  const cur = (current || '').trim().toLowerCase();
  const unset = cur ? '' : ' selected';
  const blank = `<option value=""${unset}>Set status</option>`;
  return blank + PGAUDIT_APPROVAL_STATUSES.map((opt) => {
    const sel = opt.value === cur ? ' selected' : '';
    return `<option value="${escapeHtml(opt.value)}"${sel}>${escapeHtml(opt.label)}</option>`;
  }).join('');
}

function approvalBadge(status) {
  const s = (status || '').trim().toLowerCase();
  if (s === 'approved') return '<span class="badge badge-success">Approved</span>';
  if (s === 'pending') return '<span class="badge badge-warning">Pending</span>';
  if (s === 'not_required') return '<span class="badge badge-info">Not required</span>';
  return '<span class="badge pgaudit-approval-none">Unset</span>';
}

function actionTiles(actions) {
  const max = Math.max(1, ...actions.map((a) => Number(a.count) || 0));
  return `
    <div class="pgaudit-action-tiles">
      ${actions.map((a) => {
        const n = Number(a.count) || 0;
        const pct = Math.round((n / max) * 100);
        return `
          <div class="pgaudit-action-tile">
            <div class="pgaudit-action-tile__meta">
              <span class="pgaudit-action-tile__name">${escapeHtml(a.action)}</span>
              <span class="pgaudit-action-tile__count">${n}</span>
            </div>
            <div class="pgaudit-action-tile__bar" aria-hidden="true">
              <span style="width:${pct}%"></span>
            </div>
          </div>`;
      }).join('')}
    </div>`;
}

function emptyState(title, body) {
  return `
    <div class="pgaudit-empty-state">
      <strong>${escapeHtml(title)}</strong>
      <p>${escapeHtml(body)}</p>
    </div>`;
}

function formatDetailTimestamp(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('en-IN', { timeZone: getPgauditTimezone() });
}

export function createPgauditReportPanel(rootEl, reportDef) {
  if (!rootEl || !reportDef) return { refresh: async () => {}, setScope: async () => {} };

  const defaults = defaultIstRange(10);
  const state = {
    host: '',
    from: defaults.from,
    to: defaults.to,
    loading: false,
    data: null,
    drill: null,
    error: '',
    inFlight: new Set(),
    detailsPage: 1,
    detailsPageSize: 200,
  };

  function renderScenarioTables(data) {
    const rc = reportDef.reportClass;
    if (rc === 'privileged') {
      const rows = data.privileged_users || [];
      return `
        <section class="pgaudit-card">
          <div class="pgaudit-card-head">
            <div>
              <h3>Privileged users</h3>
              <p>User totals for the range — line-level detail is in the activity table below.</p>
            </div>
          </div>
          ${rows.length ? `
            <div class="pgaudit-table-wrap">
              <table class="pgaudit-report-table">
                <thead><tr><th>User</th><th>Events</th><th>Days active</th></tr></thead>
                <tbody>${rows.map((u) => `
                  <tr>
                    <td class="pgaudit-col-user">${escapeHtml(u.user)}</td>
                    <td class="pgaudit-col-num">${u.count}</td>
                    <td>${u.days_active}</td>
                  </tr>`).join('')}</tbody>
              </table>
            </div>` : emptyState('No privileged users', `No user totals for the selected ${timezoneShortLabel()} range.`)}
        </section>`;
    }
    if (rc === 'pii_access') {
      const actions = data.pii_actions || [];
      const users = data.pii_users || [];
      return `
        <section class="pgaudit-card">
          <div class="pgaudit-card-head">
            <div>
              <h3>PII access by action</h3>
              <p>SELECT / READ / COPY / UPDATE touching columns from the latest PII scanner inventory.</p>
            </div>
          </div>
          ${actionTiles(actions)}
        </section>
        <section class="pgaudit-card">
          <div class="pgaudit-card-head">
            <div>
              <h3>Who accessed PII</h3>
              <p>Users with audit lines matched to PII columns in this ${escapeHtml(timezoneShortLabel())} range.</p>
            </div>
          </div>
          ${users.length ? `
            <div class="pgaudit-table-wrap">
              <table class="pgaudit-report-table">
                <thead><tr><th>User</th><th>Events</th><th>Days active</th></tr></thead>
                <tbody>${users.map((u) => `
                  <tr>
                    <td class="pgaudit-col-user">${escapeHtml(u.user)}</td>
                    <td class="pgaudit-col-num">${u.count}</td>
                    <td>${u.days_active}</td>
                  </tr>`).join('')}</tbody>
              </table>
            </div>` : emptyState('No PII access users', 'Run PII scanner on main-server, enable pgAudit read logging, then wait for collector sync.')}
        </section>`;
    }
    if (rc === 'role_change') {
      const actions = data.role_actions || [];
      const users = data.role_users || [];
      return `
        <section class="pgaudit-card">
          <div class="pgaudit-card-head">
            <div>
              <h3>Role &amp; permission actions</h3>
              <p>GRANT, REVOKE, CREATE / ALTER / DROP ROLE across the selected days.</p>
            </div>
          </div>
          ${actionTiles(actions)}
        </section>
        <section class="pgaudit-card">
          <div class="pgaudit-card-head">
            <div>
              <h3>Users elevated</h3>
              <p>Who received GRANT or ALTER ROLE in this range.</p>
            </div>
          </div>
          ${users.length ? `
            <div class="pgaudit-table-wrap">
              <table class="pgaudit-report-table">
                <thead><tr><th>User</th><th>GRANT</th><th>ALTER ROLE</th><th>Total</th></tr></thead>
                <tbody>${users.map((u) => `
                  <tr>
                    <td class="pgaudit-col-user">${escapeHtml(u.user)}</td>
                    <td class="pgaudit-col-num">${u.grant_count || 0}</td>
                    <td class="pgaudit-col-num">${u.alter_count || 0}</td>
                    <td class="pgaudit-col-num">${u.count}</td>
                  </tr>`).join('')}</tbody>
              </table>
            </div>` : emptyState('No role-change users', `No GRANT / ALTER ROLE activity for the selected ${timezoneShortLabel()} range.`)}
        </section>`;
    }
    if (rc === 'schema_change') {
      const actions = data.schema_actions || [];
      return `
        <section class="pgaudit-card">
          <div class="pgaudit-card-head">
            <div>
              <h3>Schema change actions</h3>
              <p>ALTER / CREATE / DROP TABLE and CREATE INDEX — mark each day as approved below.</p>
            </div>
          </div>
          ${actionTiles(actions)}
        </section>`;
    }
    return '';
  }

  function renderActivityDetails(data) {
    const showPiiCols = reportDef.reportClass === 'pii_access';
    const rows = data?.details || [];
    const total = data?.details_total ?? rows.length;
    if (!rows.length) {
      return emptyState(
        'No stored detail rows',
        showPiiCols
          ? 'Ensure PII scanner has run, pgAudit logs reads, and collector synced after inventory was available.'
          : `Run the collector — new syncs store line detail for the selected ${timezoneShortLabel()} range.`,
      );
    }
    return `
      <section class="pgaudit-card">
        <div class="pgaudit-card-head">
          <div>
            <h3>Activity detail</h3>
            <p>Stored on main-server for dashboard display · ${total} event${total === 1 ? '' : 's'} in range</p>
          </div>
        </div>
        <div class="pgaudit-table-wrap pgaudit-detail-table-wrap">
          <table class="pgaudit-report-table pgaudit-detail-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>User</th>
                <th>Action</th>
                <th>Database</th>
                <th>Object</th>
                ${showPiiCols ? '<th>PII columns</th>' : ''}
                <th>Statement</th>
              </tr>
            </thead>
            <tbody>
              ${rows.map((row) => `
                <tr>
                  <td class="pgaudit-col-ts">${escapeHtml(formatDetailTimestamp(row.timestamp))}</td>
                  <td class="pgaudit-col-user">${escapeHtml(row.user)}</td>
                  <td>${escapeHtml(row.action)}</td>
                  <td>${escapeHtml(row.database || '—')}</td>
                  <td>${escapeHtml(row.object || '—')}</td>
                  ${showPiiCols ? `<td class="pgaudit-col-object">${escapeHtml(row.pii_columns || '—')}</td>` : ''}
                  <td class="pgaudit-statement">${escapeHtml(row.statement)}</td>
                </tr>`).join('')}
            </tbody>
          </table>
        </div>
        <div class="table-pagination pgaudit-detail-pagination" data-role="details-pagination" hidden></div>
      </section>`;
  }

  function mountDetailPagination() {
    const pagerEl = rootEl.querySelector('[data-role="details-pagination"]');
    const data = state.data;
    if (!pagerEl || !data) return;
    const total = Number(data.details_total) || 0;
    const page = Number(data.details_page) || state.detailsPage || 1;
    const pageSize = Number(data.details_page_size) || state.detailsPageSize || 200;
    if (!total || !(data.details || []).length) {
      pagerEl.hidden = true;
      pagerEl.innerHTML = '';
      return;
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
      pageSizes: [50, 100, 200],
      maxButtons: 5,
      onPage: (p) => {
        if (p === state.detailsPage) return;
        state.detailsPage = p;
        void load();
      },
      onPageSize: (size) => {
        state.detailsPageSize = size;
        state.detailsPage = 1;
        void load();
      },
    });
  }

  function renderDailyStrip(series) {
    const days = (series || []).filter((row) => Number(row.count) > 0);
    if (!days.length) {
      return emptyState('No events in this range', `No ${timezoneShortLabel()} day in the selected range has a count above 0.`);
    }
    return `
      <div class="pgaudit-table-wrap">
        <table class="pgaudit-report-table">
          <thead>
            <tr>
              <th>Date</th>
              <th>Count</th>
              <th>Approval</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            ${days.map((row) => {
              const status = row.approval?.status || '';
              const busy = state.inFlight.has(row.date);
              return `
                <tr>
                  <td>
                    <div class="pgaudit-day-cell">
                      <strong>${escapeHtml(formatIstDisplay(row.date))}</strong>
                      <span>${escapeHtml(row.host || 'All hosts')}</span>
                    </div>
                  </td>
                  <td class="pgaudit-col-num pgaudit-day-count">${row.count}</td>
                  <td class="pgaudit-approval-cell">
                    <div class="pgaudit-approval-controls">
                      ${approvalBadge(status)}
                      <select class="pgaudit-approval-select" data-date="${escapeHtml(row.date)}" aria-label="Approval for ${escapeHtml(row.date)}">
                        ${approvalOptions(status)}
                      </select>
                      <button type="button" class="btn btn-secondary btn-sm pgaudit-approval-save" data-action="approve" data-date="${escapeHtml(row.date)}" data-target="${escapeHtml(row.target_id || '')}"${busy ? ' disabled' : ''}>
                        ${busy ? 'Saving…' : 'Save'}
                      </button>
                    </div>
                  </td>
                  <td>
                    <button type="button" class="pgaudit-link-btn" data-action="drill" data-date="${escapeHtml(row.date)}">SQL</button>
                  </td>
                </tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>`;
  }

  function render() {
    const data = state.data;
    const series = data?.series || [];
    const rangeLabel = formatIstRange(data?.from || state.from, data?.to || state.to);
    const total = data?.total ?? 0;
    const available = Boolean(data?.available);
    const message = data?.message || state.error || '';

    let body = '';
    if (state.loading && !data) {
      body = emptyState('Loading report…', `Fetching daily summaries for the selected ${timezoneShortLabel()} range.`);
    } else if (!available) {
      body = emptyState(
        message || 'No PgAudit summaries yet',
        'Pick a date range after the collector has synced. Detail SQL stays on the database host.',
      );
    } else {
      body = `
        <section class="pgaudit-card">
          <div class="pgaudit-card-head">
            <div>
              <h3>Daily totals</h3>
              <p>One row per ${escapeHtml(timezoneShortLabel())} day. Approve the day — not thousands of statements.</p>
            </div>
          </div>
          ${renderDailyStrip(series)}
        </section>
        ${renderScenarioTables(data)}
        ${renderActivityDetails(data)}`;
    }

    rootEl.innerHTML = `
      <div class="pgaudit-report-panel">
        <header class="pgaudit-report-hero">
          <div class="pgaudit-report-hero__copy">
            <p class="pgaudit-report-kicker">${escapeHtml(reportDef.label)}</p>
            <h2>${escapeHtml(reportDef.question || reportDef.label)}</h2>
            <p>${escapeHtml(reportDef.description || '')} · ${escapeHtml(rangeLabel)}</p>
          </div>
          <div class="pgaudit-report-hero__metric">
            <span class="pgaudit-report-hero__value">${available ? total : '—'}</span>
            <span class="pgaudit-report-hero__label">events in range</span>
          </div>
        </header>
        ${state.error && available ? `<p class="pgaudit-approval-error">${escapeHtml(state.error)}</p>` : ''}
        ${body}
        ${state.drill ? `
          <section class="pgaudit-card pgaudit-drilldown">
            <div class="pgaudit-card-head">
              <div>
                <h3>Host SQL · ${escapeHtml(formatIstDisplay(state.drill.date))}</h3>
                <p>${escapeHtml(state.drill.message || 'Run this on the monitored Postgres host. Results are not stored here.')}</p>
              </div>
              <button type="button" class="btn btn-secondary btn-sm" data-action="close-drill">Close</button>
            </div>
            ${state.drill.query ? `<pre class="pgaudit-drill-query">${escapeHtml(state.drill.query)}</pre>` : ''}
          </section>` : ''}
      </div>
    `;

    rootEl.querySelectorAll('[data-action="approve"]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const date = btn.getAttribute('data-date');
        const target = btn.getAttribute('data-target');
        const select = rootEl.querySelector(`.pgaudit-approval-select[data-date="${date}"]`);
        void saveApproval(date, target, select?.value);
      });
    });
    rootEl.querySelectorAll('[data-action="drill"]').forEach((btn) => {
      btn.addEventListener('click', () => {
        void loadDrill(btn.getAttribute('data-date'));
      });
    });
    rootEl.querySelector('[data-action="close-drill"]')?.addEventListener('click', () => {
      state.drill = null;
      render();
    });
    mountDetailPagination();
  }

  async function saveApproval(date, targetId, status) {
    if (!date || !status || state.inFlight.has(date)) return;
    state.inFlight.add(date);
    render();
    try {
      await putPgauditDailyApproval({
        target_id: targetId,
        host: state.host,
        summary_date: date,
        report_class: reportDef.reportClass,
        status,
      });
      await load();
    } catch (err) {
      state.error = err?.message || 'Approval save failed';
      render();
    } finally {
      state.inFlight.delete(date);
    }
  }

  async function loadDrill(date) {
    try {
      state.drill = await getPgauditDrillDown({
        report_class: reportDef.reportClass,
        date,
      });
    } catch (err) {
      state.drill = { date, message: err?.message || 'Could not load the host SQL template.' };
    }
    render();
  }

  async function load() {
    state.loading = true;
    state.error = '';
    render();
    try {
      state.data = await getPgauditReport({
        host: state.host,
        report_class: reportDef.reportClass,
        from: state.from,
        to: state.to,
        details_page: state.detailsPage,
        details_page_size: state.detailsPageSize,
      });
      if (state.data?.details_page) state.detailsPage = state.data.details_page;
      if (state.data?.details_page_size) state.detailsPageSize = state.data.details_page_size;
    } catch (err) {
      state.data = { available: false, message: err?.message || 'Failed to load report', series: [] };
    } finally {
      state.loading = false;
      render();
    }
  }

  return {
    refresh: load,
    setScope: ({ host, from, to } = {}) => {
      if (host !== undefined) state.host = host || '';
      if (from) state.from = from;
      if (to) state.to = to;
      state.detailsPage = 1;
      return load();
    },
  };
}
