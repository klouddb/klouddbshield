import {
  IST_MONTHS,
  daysInIstMonth,
  formatIstDisplay,
  istToday,
  parseIstYmd,
  toIstYmd,
} from '../pgaudit/pgaudit-ist.js';

const WEEKDAYS = ['Mo', 'Tu', 'We', 'Th', 'Fr', 'Sa', 'Su'];

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function clampDay(y, m, d) {
  return Math.min(d, daysInIstMonth(y, m));
}

function mondayIndex(y, m) {
  const dow = new Date(Date.UTC(y, m - 1, 1)).getUTCDay();
  return (dow + 6) % 7;
}

export function createIstDateDropdown(rootEl, options = {}) {
  if (!rootEl) return { getValue: () => '', setValue: () => {}, close: () => {} };

  const label = options.label || 'Date';
  const minYear = options.minYear || 2020;
  let value = options.value || istToday();
  let view = parseIstYmd(value) || parseIstYmd(today);
  let open = false;

  rootEl.innerHTML = `
    <div class="pgaudit-date-dd">
      <button type="button" class="pgaudit-date-dd__btn" aria-haspopup="dialog" aria-expanded="false">
        <span class="pgaudit-date-dd__label">${escapeHtml(label)}</span>
        <span class="pgaudit-date-dd__value"></span>
        <span class="pgaudit-date-dd__chevron" aria-hidden="true"></span>
      </button>
      <div class="pgaudit-date-dd__panel" hidden role="dialog" aria-label="Select ${escapeHtml(label)} date">
        <div class="pgaudit-cal-nav">
          <select class="pgaudit-cal-select" data-nav="month" aria-label="Month"></select>
          <select class="pgaudit-cal-select" data-nav="year" aria-label="Year"></select>
        </div>
        <div class="pgaudit-cal-week">${WEEKDAYS.map((d) => `<span>${d}</span>`).join('')}</div>
        <div class="pgaudit-cal-grid"></div>
      </div>
    </div>
  `;

  const wrap = rootEl.querySelector('.pgaudit-date-dd');
  const button = rootEl.querySelector('.pgaudit-date-dd__btn');
  const valueEl = rootEl.querySelector('.pgaudit-date-dd__value');
  const panel = rootEl.querySelector('.pgaudit-date-dd__panel');
  const monthSel = rootEl.querySelector('[data-nav="month"]');
  const yearSel = rootEl.querySelector('[data-nav="year"]');
  const grid = rootEl.querySelector('.pgaudit-cal-grid');

  function fillSelects() {
    const maxYear = parseIstYmd(istToday())?.y || new Date().getFullYear();
    monthSel.innerHTML = IST_MONTHS.map((name, i) => {
      const m = i + 1;
      return `<option value="${m}">${name}</option>`;
    }).join('');
    let years = '';
    for (let y = maxYear; y >= minYear; y -= 1) {
      years += `<option value="${y}">${y}</option>`;
    }
    yearSel.innerHTML = years;
    monthSel.value = String(view.m);
    yearSel.value = String(view.y);
  }

  function fillGrid() {
    const first = mondayIndex(view.y, view.m);
    const dim = daysInIstMonth(view.y, view.m);
    const cells = [];
    for (let i = 0; i < first; i += 1) {
      cells.push('<span class="pgaudit-cal-pad"></span>');
    }
    for (let d = 1; d <= dim; d += 1) {
      const ymd = toIstYmd(view.y, view.m, d);
      const today = istToday();
      const selected = ymd === value;
      const isToday = ymd === today;
      const future = ymd > today;
      cells.push(`
        <button type="button" class="pgaudit-cal-day${selected ? ' is-selected' : ''}${isToday ? ' is-today' : ''}" data-ymd="${ymd}"${future ? ' disabled' : ''}>
          ${d}
        </button>`);
    }
    grid.innerHTML = cells.join('');
  }

  function syncChrome() {
    valueEl.textContent = formatIstDisplay(value);
    button.setAttribute('aria-expanded', open ? 'true' : 'false');
    wrap.classList.toggle('is-open', open);
    panel.hidden = !open;
  }

  function openPanel() {
    const parsed = parseIstYmd(value);
    if (parsed) view = parsed;
    open = true;
    fillSelects();
    fillGrid();
    syncChrome();
  }

  function close() {
    if (!open) return;
    open = false;
    syncChrome();
  }

  function onDocPointerDown(ev) {
    if (!open) return;
    if (rootEl.contains(ev.target)) return;
    close();
  }

  function onKey(ev) {
    if (ev.key === 'Escape') close();
  }

  button.addEventListener('click', (ev) => {
    ev.preventDefault();
    ev.stopPropagation();
    if (open) close();
    else openPanel();
  });

  monthSel.addEventListener('change', () => {
    view.m = Number(monthSel.value);
    view.d = clampDay(view.y, view.m, view.d || 1);
    fillGrid();
  });
  yearSel.addEventListener('change', () => {
    view.y = Number(yearSel.value);
    view.d = clampDay(view.y, view.m, view.d || 1);
    fillGrid();
  });

  grid.addEventListener('click', (ev) => {
    const day = ev.target.closest('[data-ymd]');
    if (!day || day.disabled) return;
    ev.preventDefault();
    ev.stopPropagation();
    value = day.getAttribute('data-ymd');
    close();
    if (typeof options.onChange === 'function') options.onChange(value);
  });

  panel.addEventListener('click', (ev) => ev.stopPropagation());
  document.addEventListener('pointerdown', onDocPointerDown);
  document.addEventListener('keydown', onKey);

  fillSelects();
  fillGrid();
  syncChrome();

  return {
    getValue: () => value,
    setValue: (next) => {
      if (!next) return;
      value = next;
      const parsed = parseIstYmd(next);
      if (parsed) view = parsed;
      fillSelects();
      fillGrid();
      syncChrome();
    },
    close,
  };
}
