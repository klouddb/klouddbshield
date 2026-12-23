/** Report-timezone calendar helpers for PgAudit FROM–TO. */

export const PGAUDIT_DEFAULT_TIMEZONE = 'Asia/Kolkata';

let currentTimezone = PGAUDIT_DEFAULT_TIMEZONE;

export const PGAUDIT_TIMEZONES = [
  'Asia/Kolkata',
  'UTC',
  'Asia/Dubai',
  'Asia/Singapore',
  'Asia/Tokyo',
  'Europe/London',
  'Europe/Berlin',
  'America/New_York',
  'America/Chicago',
  'America/Los_Angeles',
  'Australia/Sydney',
];

export function getPgauditTimezone() {
  return currentTimezone || PGAUDIT_DEFAULT_TIMEZONE;
}

export function setPgauditTimezone(timezone) {
  const next = String(timezone || '').trim() || PGAUDIT_DEFAULT_TIMEZONE;
  currentTimezone = next;
  return currentTimezone;
}

export function timezoneShortLabel(timezone = getPgauditTimezone()) {
  if (timezone === 'Asia/Kolkata') return 'IST';
  if (timezone === 'UTC') return 'UTC';
  const parts = String(timezone).split('/');
  return parts[parts.length - 1].replace(/_/g, ' ');
}

export function istToday() {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: getPgauditTimezone(),
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(new Date());
}

export function istAddDays(ymd, days) {
  const [y, m, d] = String(ymd || '').split('-').map(Number);
  if (!y || !m || !d) return istToday();
  const t = Date.UTC(y, m - 1, d) + days * 86400000;
  const dt = new Date(t);
  const yy = dt.getUTCFullYear();
  const mm = String(dt.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(dt.getUTCDate()).padStart(2, '0');
  return `${yy}-${mm}-${dd}`;
}

export function defaultIstRange(days = 10) {
  const to = istToday();
  const from = istAddDays(to, -(days - 1));
  return { from, to };
}

export function formatIstDisplay(ymd) {
  const [y, m, d] = String(ymd || '').split('-').map(Number);
  if (!y || !m || !d) return ymd || '—';
  return new Date(Date.UTC(y, m - 1, d)).toLocaleDateString('en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    timeZone: 'UTC',
  });
}

export function formatIstRange(from, to) {
  const label = timezoneShortLabel();
  if (!from && !to) return 'Select a date range';
  if (from === to) return `${formatIstDisplay(from)} · ${label}`;
  return `${formatIstDisplay(from)} – ${formatIstDisplay(to)} · ${label}`;
}

export function parseIstYmd(ymd) {
  const [y, m, d] = String(ymd || '').split('-').map(Number);
  if (!y || !m || !d) return null;
  return { y, m, d };
}

export function toIstYmd(y, m, d) {
  return `${y}-${String(m).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
}

export function daysInIstMonth(y, m) {
  return new Date(Date.UTC(y, m, 0)).getUTCDate();
}

export const IST_MONTHS = [
  'January', 'February', 'March', 'April', 'May', 'June',
  'July', 'August', 'September', 'October', 'November', 'December',
];
