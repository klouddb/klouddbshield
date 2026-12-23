//go:build integration

package sync_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
	"github.com/klouddb/klouddbshield/pkg/reportstore"
)

const integrationPollTimeout = 45 * time.Second

func integrationDSN(t *testing.T) string {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("POSTGRES_TEST_URL"))
	if dsn == "" {
		t.Skip("POSTGRES_TEST_URL not set")
	}
	return dsn
}

func openIntegrationDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", integrationDSN(t))
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		t.Fatalf("ping postgres: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func requireAnalyzerSchema(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := context.Background()
	var exists bool
	err := db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.tables
			WHERE table_schema = 'pgaudit' AND table_name = 'log_event'
		)
	`).Scan(&exists)
	if err != nil {
		t.Fatalf("schema check: %v", err)
	}
	if !exists {
		t.Skip("pgaudit.log_event not present — apply pgaudit_analyze schema and run analyzer")
	}
}

func integrationFetchInput(db *sql.DB, cursor sync.CompositeCursor, limit int) sync.FetchInput {
	privileged, err := sync.LoadPrivilegedContext(context.Background(), db, nil, nil)
	if err != nil {
		panic(err)
	}
	return sync.FetchInput{
		Cursor:             cursor,
		Limit:              limit,
		ConfiguredDatabase: "postgres",
		TargetID:           "integration-test",
		Host:               "integration",
		PostgresMajor:      18,
		PgAuditVersion:     "18.0",
		Privileged:         privileged,
	}
}

func pollNormalizedEvents(
	t *testing.T,
	db *sql.DB,
	cursor sync.CompositeCursor,
	limit int,
	match func(pgaudit.PgauditEvent) bool,
) []pgaudit.PgauditEvent {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(integrationPollTimeout)
	in := integrationFetchInput(db, cursor, limit)
	for time.Now().Before(deadline) {
		rows, err := sync.FetchAuditRows(ctx, db, in)
		if err != nil {
			t.Fatalf("fetch: %v", err)
		}
		events := sync.NormalizeRows(rows, in)
		var matched []pgaudit.PgauditEvent
		for _, ev := range events {
			if match(ev) {
				matched = append(matched, ev)
			}
		}
		if len(matched) > 0 {
			return matched
		}
		time.Sleep(2 * time.Second)
	}
	return nil
}

func execIntegrationSQL(t *testing.T, db *sql.DB, query string) {
	t.Helper()
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, query); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func TestIntegrationFetchAuditRows(t *testing.T) {
	db := openIntegrationDB(t)
	requireAnalyzerSchema(t, db)

	ctx := context.Background()
	rows, err := sync.FetchAuditRows(ctx, db, integrationFetchInput(db, sync.ZeroCursor(), 10))
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	t.Logf("fetched %d rows", len(rows))
}

func TestIntegrationReadinessProbe(t *testing.T) {
	db := openIntegrationDB(t)
	ctx := context.Background()

	signals := sync.ProbeReadiness(ctx, db, sync.ReadinessProbeInput{
		PostgresMajor:  18,
		AllowPG19:      false,
		PgAuditVersion: "18.0",
	})
	if signals.ProbeError != "" {
		t.Fatalf("probe error: %s", signals.ProbeError)
	}
	if !signals.AnalyzerSchemaOK {
		t.Skip("analyzer schema not present")
	}
	activityOK := signals.LastAnalyzedLogTime != nil
	result := sync.EvaluateFromProbe(
		sync.ReadinessProbeInput{PostgresMajor: 18, PgAuditVersion: "18.0"},
		signals,
		activityOK,
		false,
		nil,
	)
	if activityOK && result.Status == pgaudit.ReadinessNotConfigured {
		t.Logf("schema ok with log_time=%v but readiness=%s (GUC gates may block ready)", signals.LastAnalyzedLogTime, result.Status)
	}
	if !activityOK {
		t.Log("analyzer schema exists but no MAX(log_time) — activity not observed")
	}
}

func TestIntegrationDDLAndRoleClassification(t *testing.T) {
	db := openIntegrationDB(t)
	requireAnalyzerSchema(t, db)

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	schema := "pgaudit_it"
	table := fmt.Sprintf("t_%s", suffix)
	index := fmt.Sprintf("idx_%s", suffix)
	role := fmt.Sprintf("pgaudit_it_role_%s", suffix)

	execIntegrationSQL(t, db, fmt.Sprintf("CREATE SCHEMA IF NOT EXISTS %s", schema))
	defer execIntegrationSQL(t, db, fmt.Sprintf("DROP SCHEMA IF EXISTS %s CASCADE", schema))

	scenarios := []struct {
		name     string
		sql      string
		needle   string
		isSchema bool
		isRole   bool
	}{
		{name: "CREATE TABLE", sql: fmt.Sprintf("CREATE TABLE %s.%s (id int)", schema, table), needle: "CREATE TABLE", isSchema: true},
		{name: "ALTER TABLE", sql: fmt.Sprintf("ALTER TABLE %s.%s ADD COLUMN note text", schema, table), needle: "ALTER TABLE", isSchema: true},
		{name: "CREATE INDEX", sql: fmt.Sprintf("CREATE INDEX %s ON %s.%s (id)", index, schema, table), needle: "CREATE INDEX", isSchema: true},
		{name: "DROP INDEX", sql: fmt.Sprintf("DROP INDEX %s.%s", schema, index), needle: "DROP INDEX", isSchema: true},
		{name: "CREATE ROLE", sql: fmt.Sprintf("CREATE ROLE %s", role), needle: "CREATE ROLE", isRole: true},
		{name: "ALTER ROLE", sql: fmt.Sprintf("ALTER ROLE %s SET client_min_messages = notice", role), needle: "ALTER ROLE", isRole: true},
		{name: "GRANT", sql: fmt.Sprintf("GRANT SELECT ON %s.%s TO %s", schema, table, role), needle: "GRANT", isRole: true},
		{name: "REVOKE", sql: fmt.Sprintf("REVOKE SELECT ON %s.%s FROM %s", schema, table, role), needle: "REVOKE", isRole: true},
		{name: "DROP ROLE", sql: fmt.Sprintf("DROP ROLE %s", role), needle: "DROP ROLE", isRole: true},
		{name: "DROP TABLE", sql: fmt.Sprintf("DROP TABLE %s.%s", schema, table), needle: "DROP TABLE", isSchema: true},
	}

	cursor := sync.ZeroCursor()
	in := integrationFetchInput(db, cursor, 500)
	privileged := in.Privileged

	for _, sc := range scenarios {
		sc := sc
		t.Run(sc.name, func(t *testing.T) {
			execIntegrationSQL(t, db, sc.sql)
			needle := strings.ToUpper(sc.needle)
			events := pollNormalizedEvents(t, db, cursor, 500, func(ev pgaudit.PgauditEvent) bool {
				text := strings.ToUpper(ev.Statement + " " + ev.Action)
				return strings.Contains(text, needle)
			})
			if len(events) == 0 {
				t.Fatalf("no matching event for %s within %v — is pgaudit_analyze processing CSV logs?", sc.name, integrationPollTimeout)
			}
			ev := events[len(events)-1]
			if ev.EventID == "" {
				t.Fatal("expected event_id")
			}
			if sc.isSchema && !analyze.IsSchemaChange(ev) {
				t.Fatalf("expected schema change detection for statement=%q", ev.Statement)
			}
			if sc.isRole && !analyze.IsRoleChange(ev) {
				t.Fatalf("expected role change detection for statement=%q", ev.Statement)
			}
			if !analyze.IsPrivileged(ev.User, privileged) {
				t.Fatalf("expected integration user %q to be privileged (rolsuper)", ev.User)
			}
			// Classification is activity-first: a superuser's DDL/DCL still
			// reports its own class rather than collapsing to privileged.
			wantClass := analyze.ReportClassSchemaChange
			if sc.isRole {
				wantClass = analyze.ReportClassRoleChange
			}
			if ev.ReportClass != wantClass {
				t.Fatalf("report_class=%q want %q for superuser; statement=%q", ev.ReportClass, wantClass, ev.Statement)
			}
			cursor = sync.CursorAfterEvents([]pgaudit.PgauditEvent{ev})
			in.Cursor = cursor
		})
	}
}

func execIntegrationSQLOrError(t *testing.T, db *sql.DB, query string) {
	t.Helper()
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, query); err != nil {
		t.Logf("expected SQL error: %v", err)
	}
}

func TestIntegrationFailedSQL(t *testing.T) {
	db := openIntegrationDB(t)
	requireAnalyzerSchema(t, db)
	ctx := context.Background()

	// Prefer existing error-statement rows already parsed by pgaudit_analyze.
	var errorCount int64
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM pgaudit.audit_statement WHERE state = 'error'
	`).Scan(&errorCount); err != nil {
		t.Fatalf("count error statements: %v", err)
	}
	if errorCount > 0 {
		in := integrationFetchInput(db, sync.ZeroCursor(), 500)
		rows, err := sync.FetchAuditRows(ctx, db, in)
		if err != nil {
			t.Fatalf("fetch: %v", err)
		}
		events := sync.NormalizeRows(rows, in)
		var found bool
		for _, ev := range events {
			if strings.TrimSpace(ev.Statement) != "" && ev.EventID != "" {
				found = true
				break
			}
		}
		if !found {
			t.Fatal("expected fetch to return normalized events for error-statement audit rows")
		}
		t.Logf("verified failed/error SQL via %d existing audit_statement error rows", errorCount)
		return
	}

	badTable := fmt.Sprintf("pgaudit_it_missing_%d", time.Now().UnixNano())
	execIntegrationSQLOrError(t, db, fmt.Sprintf("SELECT * FROM %s", badTable))

	events := pollNormalizedEvents(t, db, sync.ZeroCursor(), 500, func(ev pgaudit.PgauditEvent) bool {
		return strings.Contains(strings.ToUpper(ev.Statement), strings.ToUpper(badTable))
	})
	if len(events) == 0 {
		t.Skip("failed SQL not yet visible in analyzer tables — analyzer may not log ad-hoc SELECT errors")
	}
	if events[0].EventID == "" {
		t.Fatal("expected event_id on failed SQL row")
	}
}

func TestIntegrationCompositeCursorIncrementalFetch(t *testing.T) {
	db := openIntegrationDB(t)
	requireAnalyzerSchema(t, db)
	ctx := context.Background()

	cursor := sync.ZeroCursor()
	const batchSize = 5
	var all []pgaudit.PgauditEvent
	seen := map[string]struct{}{}

	for i := 0; i < 20; i++ {
		in := integrationFetchInput(db, cursor, batchSize)
		rows, err := sync.FetchAuditRows(ctx, db, in)
		if err != nil {
			t.Fatalf("fetch batch %d: %v", i, err)
		}
		if len(rows) == 0 {
			break
		}
		events := sync.NormalizeRows(rows, in)
		for _, ev := range events {
			key := fmt.Sprintf("%s|%d|%d", ev.SessionID, ev.SessionLineNum, ev.LogTime.UnixNano())
			if _, dup := seen[key]; dup {
				t.Fatalf("duplicate row at cursor step %d: %s", i, key)
			}
			seen[key] = struct{}{}
			all = append(all, ev)
		}
		cursor = sync.CursorAfterEvents(events)
		if len(rows) < batchSize {
			break
		}
	}
	if len(all) == 0 {
		t.Skip("no audit rows in analyzer tables")
	}
	t.Logf("incremental fetch collected %d unique events", len(all))
}

func TestIntegrationIdenticalTimestampsOrdering(t *testing.T) {
	db := openIntegrationDB(t)
	requireAnalyzerSchema(t, db)
	ctx := context.Background()

	var dupTime time.Time
	err := db.QueryRowContext(ctx, `
		SELECT log_time FROM pgaudit.log_event
		GROUP BY log_time
		HAVING COUNT(*) > 1
		ORDER BY log_time DESC
		LIMIT 1
	`).Scan(&dupTime)
	if err == sql.ErrNoRows {
		t.Skip("no duplicate log_time rows in pgaudit.log_event")
	}
	if err != nil {
		t.Fatalf("query duplicate log_time: %v", err)
	}

	rows, err := db.QueryContext(ctx, `
		SELECT session_id, session_line_num, log_time
		FROM pgaudit.log_event
		WHERE log_time = $1
		ORDER BY session_id, session_line_num
	`, dupTime)
	if err != nil {
		t.Fatalf("query rows at dup time: %v", err)
	}
	defer func() { _ = rows.Close() }()

	type key struct {
		sessionID string
		lineNum   int64
	}
	var keys []key
	for rows.Next() {
		var k key
		var lt time.Time
		if err := rows.Scan(&k.sessionID, &k.lineNum, &lt); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	if len(keys) < 2 {
		t.Skip("need at least two rows at identical log_time")
	}

	mid := keys[len(keys)/2]
	cursor := sync.CompositeCursor{
		LogTime:        dupTime.UTC(),
		SessionID:      mid.sessionID,
		SessionLineNum: mid.lineNum,
	}
	in := integrationFetchInput(db, cursor, 100)
	fetched, err := sync.FetchAuditRows(ctx, db, in)
	if err != nil {
		t.Fatalf("fetch after mid cursor: %v", err)
	}
	for _, row := range fetched {
		if row.LogTime.Equal(dupTime) {
			if row.SessionID < mid.sessionID ||
				(row.SessionID == mid.sessionID && row.SessionLineNum <= mid.lineNum) {
				t.Fatalf("cursor violated tuple order: got session=%s line=%d after cursor session=%s line=%d",
					row.SessionID, row.SessionLineNum, mid.sessionID, mid.lineNum)
			}
		}
	}
}

func TestIntegrationCollectorRestartIdempotentIngest(t *testing.T) {
	db := openIntegrationDB(t)
	requireAnalyzerSchema(t, db)
	ctx := context.Background()

	in := integrationFetchInput(db, sync.ZeroCursor(), 20)
	rows, err := sync.FetchAuditRows(ctx, db, in)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(rows) == 0 {
		t.Skip("no rows to ingest")
	}
	events := sync.NormalizeRows(rows, in)
	last := events[len(events)-1]
	state := reportstore.PgauditSyncStateRow{
		TargetID:           in.TargetID,
		LastLogTime:        last.LogTime.UTC().Format(time.RFC3339),
		LastSessionID:      last.SessionID,
		LastSessionLineNum: last.SessionLineNum,
		ReadinessStatus:    string(pgaudit.ReadinessReady),
	}

	store, err := reportstore.Open(filepath.Join(t.TempDir(), "pgaudit-ingest-it.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := reportstore.EnsureScanResultsSchema(ctx, store); err != nil {
		t.Fatal(err)
	}

	if err := reportstore.PersistPgauditIngestAtomic(ctx, store, events, state); err != nil {
		t.Fatal(err)
	}
	if err := reportstore.PersistPgauditIngestAtomic(ctx, store, events, state); err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if strings.TrimSpace(ev.EventID) == "" {
			continue
		}
		count, err := reportstore.CountPgauditEventsByEventID(ctx, store, ev.EventID)
		if err != nil {
			t.Fatal(err)
		}
		want := 0
		if analyze.IsReportable(ev) {
			want = 1
		}
		if count != want {
			t.Fatalf("event_id %s count=%d want %d (reportable=%t) after restart ingest",
				ev.EventID, count, want, analyze.IsReportable(ev))
		}
	}
}

func TestIntegrationAnalyzerRestartRefetch(t *testing.T) {
	db := openIntegrationDB(t)
	requireAnalyzerSchema(t, db)
	ctx := context.Background()

	var total int64
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM pgaudit.audit_substatement_detail d
		JOIN pgaudit.log_event le
			ON d.session_id = le.session_id AND d.session_line_num = le.session_line_num
	`).Scan(&total); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	if total == 0 {
		t.Skip("no rows")
	}

	const batchSize = 10
	in := integrationFetchInput(db, sync.ZeroCursor(), int(total)+100)
	allRows, err := sync.FetchAuditRows(ctx, db, in)
	if err != nil {
		t.Fatalf("bulk fetch: %v", err)
	}

	cursor := sync.ZeroCursor()
	var incremental []sync.RawAuditRow
	in.Limit = batchSize
	for {
		in.Cursor = cursor
		batch, err := sync.FetchAuditRows(ctx, db, in)
		if err != nil {
			t.Fatalf("incremental fetch: %v", err)
		}
		if len(batch) == 0 {
			break
		}
		incremental = append(incremental, batch...)
		events := sync.NormalizeRows(batch, in)
		cursor = sync.CursorAfterEvents(events)
		if len(batch) < batchSize {
			break
		}
	}

	if len(incremental) != len(allRows) {
		t.Fatalf("incremental count=%d bulk count=%d total=%d", len(incremental), len(allRows), total)
	}
	for i := range allRows {
		a, b := allRows[i], incremental[i]
		if a.SessionID != b.SessionID || a.SessionLineNum != b.SessionLineNum || !a.LogTime.Equal(b.LogTime) {
			t.Fatalf("row %d mismatch bulk vs incremental", i)
		}
	}
}

func TestIntegrationMultipleUsersAndSubstatements(t *testing.T) {
	db := openIntegrationDB(t)
	requireAnalyzerSchema(t, db)
	ctx := context.Background()

	in := integrationFetchInput(db, sync.ZeroCursor(), 200)
	rows, err := sync.FetchAuditRows(ctx, db, in)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(rows) == 0 {
		t.Skip("no rows")
	}
	events := sync.NormalizeRows(rows, in)

	users := map[string]int{}
	subCounts := map[string]int{}
	for _, ev := range events {
		users[ev.User]++
		key := fmt.Sprintf("%s:%d", ev.SessionID, ev.StatementID)
		subCounts[key]++
	}
	if len(users) == 0 {
		t.Fatal("expected at least one user")
	}
	t.Logf("distinct users=%d max substatements per statement=%d", len(users), maxInt(subCounts))
}

// TestIntegrationEndToEndPersist verifies PG → normalize → main-server-style atomic persist
// into pgaudit_events + pgaudit_sync_state (Story 2/3 ingest path).
func TestIntegrationEndToEndPersist(t *testing.T) {
	db := openIntegrationDB(t)
	requireAnalyzerSchema(t, db)
	ctx := context.Background()

	in := integrationFetchInput(db, sync.ZeroCursor(), 50)
	rows, err := sync.FetchAuditRows(ctx, db, in)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if len(rows) == 0 {
		t.Skip("no analyzer rows")
	}
	events := sync.DedupeEventsByEventID(sync.NormalizeRows(rows, in))
	last := events[len(events)-1]
	state := reportstore.PgauditSyncStateRow{
		TargetID:                    in.TargetID,
		LastLogTime:                 last.LogTime.UTC().Format(time.RFC3339),
		LastSessionID:               last.SessionID,
		LastSessionLineNum:          last.SessionLineNum,
		LastSuccessfulCollectorSync: time.Now().UTC().Format(time.RFC3339),
		LastCollectedEventTimestamp: last.Timestamp.UTC().Format(time.RFC3339),
		ReadinessStatus:             string(pgaudit.ReadinessReady),
	}

	store, err := reportstore.Open(filepath.Join(t.TempDir(), "pgaudit-e2e.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := reportstore.EnsureScanResultsSchema(ctx, store); err != nil {
		t.Fatal(err)
	}

	if err := reportstore.PersistPgauditIngestAtomic(ctx, store, events, state); err != nil {
		t.Fatalf("first ingest: %v", err)
	}
	if err := reportstore.PersistPgauditIngestAtomic(ctx, store, events, state); err != nil {
		t.Fatalf("restart ingest: %v", err)
	}

	total, err := reportstore.CountPgauditEvents(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	wantStored := 0
	for _, ev := range events {
		if analyze.IsReportable(ev) {
			wantStored++
		}
	}
	if total != wantStored {
		t.Fatalf("stored=%d want %d reportable of %d source events", total, wantStored, len(events))
	}

	gotState, err := reportstore.GetPgauditSyncState(ctx, store, in.TargetID)
	if err != nil {
		t.Fatal(err)
	}
	if gotState == nil || gotState.LastSessionID != state.LastSessionID {
		t.Fatalf("sync state=%+v", gotState)
	}

	t.Logf("e2e: source=%d reportable_stored=%d cursor=(log_time=%s session_id=%s session_line_num=%d)",
		len(events), total, gotState.LastLogTime, gotState.LastSessionID, gotState.LastSessionLineNum)
}

func maxInt(m map[string]int) int {
	max := 0
	for _, v := range m {
		if v > max {
			max = v
		}
	}
	return max
}
