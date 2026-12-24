#!/usr/bin/env bash
# Generate N daily PostgreSQL csvlog-style files for pgaudit_analyze ingestion tests.
# Does NOT push to main-server — run pgaudit_analyze on OUT_DIR, then ciscollector --setup-cron.
#
# Usage:
#   ./scripts/seed-pgaudit-90d-csvlogs.sh /var/lib/postgresql/18/data/log 90
# Default: 90 files, 100 synthetic audit rows per file (9000 total).
#
set -euo pipefail

OUT_DIR="${1:-./testdata/pgaudit-90d-logs}"
DAYS="${2:-90}"
LINES_PER_DAY="${3:-100}"

mkdir -p "${OUT_DIR}"

# Minimal csvlog header (PostgreSQL csvlog; extra columns may be added by your major version).
CSV_HEADER='log_time,user_name,database_name,process_id,connection_from,session_id,session_line_num,command_tag,session_start_time,virtual_transaction_id,transaction_id,error_severity,sql_state_code,message,detail,hint,internal_query,internal_query_pos,context,query,query_pos,location,application_name,backend_type,leader_pid,query_id'

day_ago() {
  local n="$1"
  if date -u -d "@0" +%Y-%m-%d >/dev/null 2>&1; then
    date -u -d "-${n} days" +%Y-%m-%d
  else
    date -u -v-"${n}"d +%Y-%m-%d
  fi
}

stamp() {
  local day="$1"
  local hour="$2"
  printf '%s %02d:15:00.000 UTC' "${day}" "${hour}"
}

for offset in $(seq 0 $((DAYS - 1))); do
  day="$(day_ago "${offset}")"
  file="${OUT_DIR}/postgresql-${day}.csv"
  {
    echo "${CSV_HEADER}"
    for h in $(seq 0 $((LINES_PER_DAY - 1))); do
      ts="$(stamp "${day}" "${h}")"
      sid="seed-${day}-${h}"
      audit_msg="AUDIT: SESSION,${h},1,READ,SELECT,,postgres,public.customers,SELECT email FROM customers LIMIT 1"
      # Quote fields that may contain commas; keep query empty so message carries audit text.
      printf '"%s","postgres","postgres",%s,"[local]","%s",1,"SELECT","%s","0/0",0,"LOG",,"LOG: %s",,,,,"",,,,"psql","client backend",,\n' \
        "${ts}" "$((1000 + h))" "${sid}" "${ts}" "${audit_msg}" "${audit_msg}"
    done
  } >"${file}"
  echo "wrote ${file} (${LINES_PER_DAY} rows)"
done

echo ""
echo "Done: ${DAYS} files under ${OUT_DIR}"
echo "Next (on DB host):"
echo "  1) Ensure csvlog / logging_collector match your cluster (or copy files where pgaudit_analyze reads them)."
echo "  2) Run pgaudit_analyze (Perl) to load into pgaudit.log_event — use your site’s pgaudit_analyze command."
echo "  3) ./ciscollector --setup-cron --config /path/to/kshieldconfig.toml  ( [pgaudit] enabled )"