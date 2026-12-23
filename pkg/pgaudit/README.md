# pkg/pgaudit — PgAudit Dashboard core (Stories 1–3)

Story 1 provides the version-aware core layer. Story 2 adds main-server storage. Story 3 adds collector sync and ingest. REST report APIs and the dashboard UI arrive in later stories.

## Architecture

```
Target PostgreSQL (PG14–18 officially supported by pgAudit)
      ↓
pgAudit (version matched per major; extversion from pg_extension at runtime)
      ↓
CSV audit log
      ↓
pgaudit_analyze (external Perl daemon — NOT reimplemented by KloudDB Shield)
      ↓
pgaudit.* tables
      ↓
ciscollector (Story 3 — composite cursor sync)
      ↓
Normalized PgauditEvent (classified, reportable only)
      ↓
IST daily rollups (counts + action/user summaries)
      ↓
POST /api/collector/pgaudit schema v4 (no per-event rows)
      ↓
main-server SQLite: pgaudit_daily_* (Story 2 / v4)
      ↓
GET /api/pgaudit/report + four scenario dashboards
```

## Best-effort telemetry

PgAudit collection is **audit telemetry**, not lossless or transactional audit history. Completeness depends on:

- PostgreSQL logging configuration
- pgAudit extension and `pgaudit.log` settings
- CSV log availability and rotation
- External [pgaudit_analyze](https://github.com/pgaudit/pgaudit_analyze) Perl daemon health
- CSV log directory read permissions
- ciscollector sync health
- main-server ingest availability

See `CollectionHealth` and `BestEffortTelemetryNote` in `semantics.go`.

## Compatibility tiers

**Do not conflate official pgAudit support with KloudDB validation.**

| Tier | Package API | Meaning |
|------|-------------|---------|
| Official | `OfficialSupportForMajor` | pgAudit upstream docs (PG14–18 official; PG19 experimental; &lt;14 unsupported) |
| KloudDB | `KloudDBValidationForMajor` | Integration test matrix status (`validated` / `not_validated` / `experimental` / `unsupported`) |

Runtime pgAudit version detection uses `QueryPgAuditExtVersion` against `pg_extension.extversion` — never hardcoded installed versions.

## Readiness

Readiness distinguishes **schema presence** from **observed analyzer activity** (not process liveness).

Statuses: `ready`, `unsupported`, `not_configured`, `error`.

GUC checks mirror dashboard critical checks:

- `CheckPgAuditInstalled` — `shared_preload_libraries` includes `pgaudit`
- `CheckPgAuditLogOK` — `pgaudit.log` includes `role`, `ddl`, `write`
- `CheckCSVLoggingOK` — persistent CSV logging for analyzer ingestion

Schema existence alone does **not** produce `ready`. Recent analyzer activity must be observed (e.g. increasing `MAX(log_event.log_time)`).

## Database resolver

`analyze.ResolveDatabase` applies a locked 3-priority contract:

1. Database from audit/log source (`log_event`, `%d` in `log_line_prefix`, parseable auth logs)
2. Configured target/analyzer database (`[postgres].dbname`, `[pgaudit].analyze_dbname`)
3. Empty string + `DatabaseUnavailable: true`

**Never** call `current_database()` for historical events. `pgaudit.session` has no database column.

## Report classification

| Report | Detection |
|--------|-----------|
| Privileged Activity | `pg_roles.rolsuper` **or** configured privileged users/roles |
| Role Changes | `GRANT`, `REVOKE`, `CREATE ROLE`, `ALTER ROLE`, `DROP ROLE` |
| Schema Changes | `ALTER TABLE`, `CREATE TABLE`, `DROP TABLE`, `CREATE INDEX`, `DROP INDEX` |
| PII column access | SQL matched to **PII scanner inventory** (`GET /api/collector/pii-inventory`) — read/write/copy on inventoried columns |

Privileged classification uses role metadata — not role name heuristics alone.

PII matching runs on the collector after normalize; it does **not** change how PII scanner results are stored. Events may belong to multiple scenarios (e.g. privileged + PII). Daily `pii_access_count` is separate from classic `event_count` rollups.

## Main-server storage (v4, IST, bounded)

| Where | What |
|-------|------|
| Postgres host | Full `pgaudit.log_event` detail |
| Main-server SQLite | Daily IST summaries + capped action/user rollups only |

Tables: `pgaudit_daily_summaries`, `pgaudit_daily_action_counts`, `pgaudit_daily_user_counts` (top 20 users per class per day), `pgaudit_summary_batches` (ingest idempotency), `pgaudit_daily_approvals`, `pgaudit_sync_state`.

Timezone is **Asia/Kolkata** only. A 10-day FROM–TO request returns 10 series rows (count `0` on empty days). Growth is on the order of hundreds of rows per target per year, not per-event GB.

Collector ingest is `schema_version: "v4"` with `daily_rollups` and optional compact `events[]` (dashboard detail rows only). Legacy v1/v2 full ingest remains for older clients.

Drill-down: `GET /api/pgaudit/drill-down` returns a `pgaudit.log_event` SQL template for one IST day. Results are not stored on main-server.

## External dependency: pgaudit_analyze

KloudDB Shield expects an external **Perl-based** [pgaudit_analyze](https://github.com/pgaudit/pgaudit_analyze) deployment. Prerequisites include Perl, DBI, and DBD::Pg. The collector must not crash when the analyzer is missing; readiness reports `not_configured` or `error` instead.

## Story 3 — collector sync (`pkg/pgaudit/sync`)

The collector reads **pgaudit_analyze** tables on the target host using a **locked composite cursor** — not overlap windows, not timestamp-only cursors.

### Composite cursor

Stored in `pgaudit_sync_state`:

- `last_log_time`
- `last_session_id`
- `last_session_line_num`

Query semantics (locked):

```sql
WHERE (le.log_time, le.session_id, le.session_line_num) > ($1, $2, $3)
ORDER BY le.log_time, le.session_id, le.session_line_num
LIMIT $4
```

`event_id` is an **idempotency key only** (`ON CONFLICT DO NOTHING` on ingest). It does not replace the composite cursor.

### Cursor advancement (failure-safe)

```
READ from pgaudit.* → NORMALIZE → POST to main-server
                                      ↓
                         successful atomic persist (v4 daily rollups + sync_state)
                                      ↓
                         composite cursor advanced
                                      ↓
                         POST/ingest failure → cursor NOT advanced; retry later
```

Batch ingestion is **atomic**: partial batches roll back; the collector does not silently lose events.

### Normalization

`sync.FetchAuditRows` + `sync.NormalizeRows` produce canonical `pgaudit.PgauditEvent` values. Story 1 helpers are applied on every row:

- `analyze.ResolveDatabase` — 3-priority database resolver (never `current_database()`)
- `analyze.ClassifyAndApply` — privileged (`rolsuper` + configured users/roles), role changes, schema changes
- `sync.LoadPrivilegedContext` — queries `pg_roles` / `pg_auth_members` on the target

### Collector wiring

- Runner: `cmd/ciscollector/pgauditrunner.go` (config-gated via `[pgaudit].enabled`)
- Cron registration: `cmd/ciscollector/crons.go` when `[[crons]]` includes `pgaudit` or `all`
- Config: `[pgaudit]` in `kshieldconfig.toml` (`analyze_dbname`, `sync_batch_size`, privileged users/roles)

### Main-server ingest endpoints (collector auth)

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/api/collector/pgaudit/sync-state?target_id=` | Read composite cursor for a target |
| `POST` | `/api/collector/pgaudit` | Atomic batch ingest (events + sync_state) |

Handlers: `cmd/main-server/pgaudit_collector_handlers.go`, `pgaudit_data_handler.go`. Persistence: `reportstore.PersistPgauditIngestAtomic`.

Collector push client: `pkg/mainserverclient/pgaudit_push.go` (`GetPgauditSyncState`, `PushPgauditIngest`). Failed POSTs queue via the existing collector retry mechanism (`Client.send` + `FlushRetries`).

### Readiness in Story 3

`sync.ProbeReadiness` distinguishes:

- **analyzer schema** — `pgaudit.log_event` exists
- **analyzer activity** — `MAX(log_time)` observed (not Perl process health)
- **collector sync** — recent successful ingest recorded in sync state

Schema existence alone does **not** imply `ready`. Story 3 does not fabricate analyzer process liveness.

## Approval constants (Story 6+)

`ApprovalStatusApproved`, `ApprovalStatusPending`, and `ApprovalStatusNotRequired` are defined in Story 1 for later API/UI use. No approval logic lives in this package yet.

## Integration test scenarios (documented for Story 7)

### DDL

- CREATE TABLE, ALTER TABLE, CREATE INDEX, DROP INDEX, DROP TABLE

### ROLE

- CREATE ROLE, ALTER ROLE, GRANT, REVOKE, DROP ROLE

### Edge cases

- Failed SQL statements
- Multiple statements/substatements per session
- Multiple users and databases (when resolver provides database)
- Identical timestamps (composite cursor correctness — Story 3)
- Duplicate ingestion (`event_id` UNIQUE — Story 2)
- Collector restart, analyzer restart, POST failure (cursor must not advance)

## Test gates

### Story 1

```bash
go test ./pkg/pgaudit/...
```

### Story 2

```bash
go test ./pkg/reportstore/... ./pkg/repository/...
```

### Story 3 unit tests

Included in `go test ./pkg/pgaudit/...` (`pkg/pgaudit/sync/*_test.go`, excluding integration tag).

### Story 3 integration tests (requires running PostgreSQL + pgaudit_analyze)

These tests use the `integration` build tag and **require a live PostgreSQL instance** with the pgaudit_analyze schema applied and the analyzer processing CSV logs:

```bash
export POSTGRES_TEST_URL='postgres://user:pass@localhost:5432/postgres?sslmode=disable'
go test -tags=integration ./pkg/pgaudit/sync/... -v
```

Integration coverage includes:

- DDL/ROLE classification against real analyzer rows (CREATE/ALTER/DROP TABLE, INDEX, ROLE, GRANT, REVOKE)
- Failed SQL visibility (when logged by pgAudit)
- Composite cursor incremental fetch (no overlap/gaps)
- Identical `log_time` tuple ordering
- Collector restart idempotent ingest (`event_id` uniqueness)
- Analyzer restart refetch equivalence
- Readiness probe (schema vs activity)

Tests skip gracefully when `POSTGRES_TEST_URL` is unset or the analyzer schema is missing.

## Story 4 — REST APIs (`GET /api/pgaudit/*`)

Dashboard read APIs (same auth pattern as other dashboard GETs):

| Method | Path | Purpose |
|--------|------|---------|
| `GET` | `/api/pgaudit/summary` | Fleet summary + per-host counts (`from`/`to` optional IST dates; omit = all stored days) |
| `GET` | `/api/pgaudit/readiness` | Stored readiness/sync health per target |
| `GET` | `/api/pgaudit/report` | IST FROM–TO summarized scenario report (`report_class`, `from`, `to`, `host`, optional `details_page`, `details_page_size` ≤200 for activity detail) |
| `PUT` | `/api/pgaudit/daily-approvals` | Approve one IST day + report class |
| `GET` | `/api/pgaudit/drill-down` | Returns a `pgaudit.log_event` SQL template (detail is not stored on main-server) |
| `GET` | `/api/pgaudit/privileged-activity` | Legacy event list (v2 `pgaudit_events` only) |
| `GET` | `/api/pgaudit/role-changes` | Legacy event list |
| `GET` | `/api/pgaudit/schema-changes` | Legacy event list |
| `PUT` | `/api/pgaudit/approvals/{eventId}` | Legacy per-event approval |

**v4 storage (min SQLite):** one row per target per IST day in `pgaudit_daily_summaries`, plus capped action/user rollups, plus reportable events in `pgaudit_events` for dashboard detail tables. Timezone is **Asia/Kolkata**. Dashboard tabs:

1. Privileged — daily strip + user totals  
2. Role changes — GRANT/REVOKE/CREATE/ALTER/DROP ROLE + users  
3. Schema changes — ALTER/CREATE/DROP TABLE, CREATE INDEX  

`from`/`to` on `/api/pgaudit/report` are inclusive **YYYY-MM-DD IST** dates. Series always includes every calendar day in the range (count `0` when empty).

**VPS cleanup after cutover:** optional `DELETE FROM pgaudit_events;` (backup first). Historical days before the first v4 sync are not backfilled.

When PgAudit is not configured, list endpoints return **503** with `available: false` and an empty `items` array.

### Preserved integration observations

1. **Readiness policy** — hosts with `pgaudit.log = role,ddl` (missing `write`) remain `not_configured` per Story 1 GUC checks; this is intentional.
2. **HTTP boundary** — Story 3 persistence is validated; live `ciscollector → POST /api/collector/pgaudit` HTTP should be covered by a dedicated integration test (not Story 5 frontend).
3. **Failed SQL timing** — ad-hoc failed `SELECT` may not appear in `pgaudit_analyze` tables within short poll windows; integration tests validate error-state rows when present.

### Story 4 test gate

```bash
go test ./pkg/mainserver/service/... ./pkg/reportstore/...
```

## Story 5 — frontend shell (IST daily summaries)

- Page: `#pgaudit-dashboard` (`front/pages/pgaudit-dashboard.html`)
- API client: `front/scripts/api/services/pgaudit.js`
- Report registry: `front/scripts/pgaudit/pgaudit-reports.js`
- Scenario panels: `front/scripts/components/pgaudit-report-panel.js`
- IST date helpers: `front/scripts/pgaudit/pgaudit-ist.js`

Global chrome: **date range (IST)** From–To plus optional host, then Apply. No Last 10 days shortcut and no user/db/action/object search filters.

Each report tab is a different PDF-aligned layout:

1. Privileged — daily strip + user totals (what did DBAs do?)
2. Role changes — GRANT/REVOKE/CREATE/ALTER/DROP ROLE + users (GRANT / ALTER ROLE / total)
3. Schema changes — ALTER/CREATE/DROP TABLE, CREATE INDEX

Subtitle: summarized on main-server; full Timestamp/Statement lines stay on the database host.

Navigate via hash: `#pgaudit-dashboard` (sidebar nav is Story 7).

## Story 6 — daily approval + drill-down

The daily strip on each report tab has an **Approval** column (one status per IST day + report class):

- Status dropdown: `approved`, `pending`, `not_required`
- **Save** calls `PUT /api/pgaudit/daily-approvals`
- On success: refreshes the report (zero-filled series + approval badge)
- In-flight guard disables duplicate saves per date

**Detail query** on a day calls `GET /api/pgaudit/drill-down` and shows a read-only `pgaudit.log_event` SQL template. Main-server does not store or proxy event rows.

**Live verification:** daily approval cycle pending → approved → not_required against rebuilt `main-server` (`make front-sync` + `make build-main-server`).

## Profiling (pprof) — quarterly / 90-day soak

Optional CPU and heap capture while PgAudit sync or report load runs ([Go pprof](https://pkg.go.dev/net/http/pprof)).

**Collector** (sync path, PII matching, push):

```bash
./ciscollector --setup-cron --config /etc/klouddbshield --pprof-addr 127.0.0.1:6060
```

**Main-server** (report APIs under load):

```bash
./main-server -addr :8081 -pprof-addr 127.0.0.1:6061
```

**While traffic runs** (other terminal):

```bash
go tool pprof http://127.0.0.1:6060/debug/pprof/profile?seconds=30
go tool pprof -http=:8082 http://127.0.0.1:6060/debug/pprof/heap
```

Package tests without HTTP:

```bash
go test -cpuprofile=cpu.pprof ./pkg/pgaudit/sync/... -run TestDrain -count=1
go tool pprof cpu.pprof
```

Bind `pprof` to **localhost** only in production; do not expose on public interfaces.

## Story 7 — navigation, operator docs, collector HTTP verification

### User-facing

- Sidebar **Scans → PgAudit Dashboard** (`data-page="pgaudit-dashboard"`)
- Direct hash `#pgaudit-dashboard` unchanged
- Operator documentation in `kshieldconfig_example.toml` and this README

### Deploy (embedded frontend)

```bash
make front-sync
make build-main-server
```

`cmd/main-server/dist` is build output (gitignored). Rebuild after frontend changes so `go:embed` serves current assets.

### Collector HTTP routes (tested in Story 7)

| Method | Path | Auth |
|--------|------|------|
| `POST` | `/api/collector/pgaudit` | `requireCollectorToken` (Bearer) + optional body token match |
| `GET` | `/api/collector/pgaudit/sync-state?target_id=` | `requireCollectorToken` (Bearer) |

Handler tests exercise **registered routes** via `httptest` + `mux` + `requireCollectorToken` middleware.

### Story 7 test gate

```bash
go test ./...
go test ./cmd/main-server/... -run PgauditCollector
go test ./pkg/pgaudit/...
go test ./pkg/reportstore/... ./pkg/repository/...
go test ./pkg/mainserver/service/...
```

### Manual verification checklist

1. Sidebar: Scans → PgAudit Dashboard (nav active)
2. `#pgaudit-dashboard` direct navigation
3. Tabs: Readiness, Privileged Activity, Role Changes, Schema Changes
4. FROM–TO IST (10 days → 10 daily rows, empty days count 0)
5. Daily approval cycle: pending → approved → not_required (persists after re-fetch)
6. Detail query panel shows a host-side SQL template (no SQLite event rows)

### Phase 1 complete

Stories 1–7 deliver additive PgAudit dashboard Phase 1. Deferred: CSV export, RBAC, approval notes/tickets, deep-link report tabs, host-detail cross-links.
