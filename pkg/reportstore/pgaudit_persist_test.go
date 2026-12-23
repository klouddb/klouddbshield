package reportstore

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

func testPgauditEvent(eventID string) pgaudit.PgauditEvent {
	now := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	return pgaudit.PgauditEvent{
		EventID:         eventID,
		Timestamp:       now,
		Host:            "db.example.com",
		TargetID:        "postgres:db.example.com:5432:app",
		PostgresMajor:   16,
		PgAuditVersion:  "16.0",
		User:            "app_user",
		ApplicationName: "psql",
		Database:        "app",
		SessionID:       "sess-1",
		StatementID:     1,
		SubstatementID:  0,
		LogTime:         now,
		SessionLineNum:  42,
		Action:          "DDL",
		ObjectType:      "TABLE",
		Object:          "public.users",
		Statement:       "CREATE TABLE public.users(id int)",
		ReportClass:     pgaudit.ReportClassSchemaChange,
	}
}

func openPgauditTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "pgaudit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := EnsureScanResultsSchema(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestEnsurePgauditSchema(t *testing.T) {
	db := openPgauditTestDB(t)
	for _, table := range []string{"pgaudit_events", "pgaudit_sync_state", "pgaudit_approvals"} {
		var name string
		err := db.QueryRow(`
			SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?
		`, table).Scan(&name)
		if err != nil {
			t.Fatalf("table %s: %v", table, err)
		}
	}
}

func TestPersistPgauditEventsBatchIdempotent(t *testing.T) {
	db := openPgauditTestDB(t)
	ctx := context.Background()
	ev := testPgauditEvent("evt-dup-1")

	if err := PersistPgauditEventsBatchAtomic(ctx, db, []pgaudit.PgauditEvent{ev}); err != nil {
		t.Fatal(err)
	}
	if err := PersistPgauditEventsBatchAtomic(ctx, db, []pgaudit.PgauditEvent{ev}); err != nil {
		t.Fatal(err)
	}

	count, err := CountPgauditEventsByEventID(ctx, db, ev.EventID)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("event_id count=%d want 1", count)
	}
	total, err := CountPgauditEvents(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 {
		t.Fatalf("total count=%d want 1", total)
	}
}

func TestPersistPgauditEventsBatchAtomicRollback(t *testing.T) {
	db := openPgauditTestDB(t)
	ctx := context.Background()
	good := testPgauditEvent("evt-rollback-1")
	bad := testPgauditEvent("")
	bad.EventID = ""

	err := PersistPgauditEventsBatchAtomic(ctx, db, []pgaudit.PgauditEvent{good, bad})
	if err == nil {
		t.Fatal("expected batch error")
	}

	total, err := CountPgauditEvents(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if total != 0 {
		t.Fatalf("total count=%d want 0 after rollback", total)
	}
}

func TestPgauditEventModelRoundTrip(t *testing.T) {
	ev := testPgauditEvent("evt-roundtrip")
	row := PgauditEventFromModel(ev, "uuid-1", time.Now().UTC().Format(time.RFC3339))
	got := PgauditEventToModel(row)
	if got.EventID != ev.EventID || got.User != ev.User || got.Database != ev.Database {
		t.Fatalf("round trip mismatch: %+v vs %+v", got, ev)
	}
	if !got.DatabaseUnavailable && ev.DatabaseUnavailable {
		t.Fatal("expected database_unavailable preserved")
	}
}

func TestPgauditSyncStateUpsertGet(t *testing.T) {
	db := openPgauditTestDB(t)
	ctx := context.Background()
	state := PgauditSyncStateRow{
		TargetID:                    "postgres:host:5432:db",
		LastLogTime:                 "2026-03-15T12:00:00Z",
		LastSessionID:               "sess-9",
		LastSessionLineNum:          100,
		LastSuccessfulCollectorSync: "2026-03-15T12:05:00Z",
		ReadinessStatus:             string(pgaudit.ReadinessReady),
	}
	if err := UpsertPgauditSyncState(ctx, db, state); err != nil {
		t.Fatal(err)
	}
	got, err := GetPgauditSyncState(ctx, db, state.TargetID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.LastSessionID != state.LastSessionID {
		t.Fatalf("sync state=%+v", got)
	}
}

func TestPgauditApprovalUpsertGet(t *testing.T) {
	db := openPgauditTestDB(t)
	ctx := context.Background()
	ev := testPgauditEvent("evt-approval-1")
	if err := PersistPgauditEventsBatchAtomic(ctx, db, []pgaudit.PgauditEvent{ev}); err != nil {
		t.Fatal(err)
	}
	approval := PgauditApprovalRow{
		EventID:   ev.EventID,
		Status:    pgaudit.ApprovalStatusPending,
		TicketID:  "JIRA-1",
		Notes:     "review",
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		UpdatedBy: "admin",
	}
	if err := UpsertPgauditApproval(ctx, db, approval); err != nil {
		t.Fatal(err)
	}
	got, err := GetPgauditApproval(ctx, db, ev.EventID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Status != approval.Status {
		t.Fatalf("approval=%+v", got)
	}
}
