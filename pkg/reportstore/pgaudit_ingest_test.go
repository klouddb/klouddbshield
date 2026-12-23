package reportstore

import (
	"context"
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
)

func TestPersistPgauditIngestAtomicUpdatesSyncState(t *testing.T) {
	db := openPgauditTestDB(t)
	ctx := context.Background()
	ev := testPgauditEvent("evt-ingest-1")
	ts := time.Date(2026, 3, 15, 13, 0, 0, 0, time.UTC)
	state := PgauditSyncStateRow{
		TargetID:                    ev.TargetID,
		LastLogTime:                 ts.Format(time.RFC3339),
		LastSessionID:               "sess-ingest",
		LastSessionLineNum:          99,
		LastSuccessfulCollectorSync: time.Now().UTC().Format(time.RFC3339),
		ReadinessStatus:             string(pgaudit.ReadinessReady),
	}
	if err := PersistPgauditIngestAtomic(ctx, db, []pgaudit.PgauditEvent{ev}, state); err != nil {
		t.Fatal(err)
	}
	got, err := GetPgauditSyncState(ctx, db, ev.TargetID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.LastSessionID != state.LastSessionID {
		t.Fatalf("sync state=%+v", got)
	}
	count, err := CountPgauditEventsByEventID(ctx, db, ev.EventID)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("count=%d want 1", count)
	}
}

func TestPersistPgauditIngestAtomicRollbackOnBadEvent(t *testing.T) {
	db := openPgauditTestDB(t)
	ctx := context.Background()
	good := testPgauditEvent("evt-ingest-rollback")
	bad := testPgauditEvent("")
	bad.EventID = ""
	state := PgauditSyncStateRow{
		TargetID:           good.TargetID,
		LastLogTime:        sync.ZeroCursor().LogTime.Format(time.RFC3339),
		LastSessionID:      "s",
		LastSessionLineNum: 1,
	}
	err := PersistPgauditIngestAtomic(ctx, db, []pgaudit.PgauditEvent{good, bad}, state)
	if err == nil {
		t.Fatal("expected ingest error")
	}
	got, err := GetPgauditSyncState(ctx, db, good.TargetID)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("sync state should not persist after rollback: %+v", got)
	}
	total, err := CountPgauditEvents(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if total != 0 {
		t.Fatalf("total=%d want 0", total)
	}
}

func TestPersistPgauditIngestAtomicIdempotent(t *testing.T) {
	db := openPgauditTestDB(t)
	ctx := context.Background()
	ev := testPgauditEvent("evt-ingest-dup")
	state := PgauditSyncStateRow{
		TargetID:           ev.TargetID,
		LastLogTime:        ev.LogTime.Format(time.RFC3339),
		LastSessionID:      ev.SessionID,
		LastSessionLineNum: ev.SessionLineNum,
	}
	if err := PersistPgauditIngestAtomic(ctx, db, []pgaudit.PgauditEvent{ev}, state); err != nil {
		t.Fatal(err)
	}
	if err := PersistPgauditIngestAtomic(ctx, db, []pgaudit.PgauditEvent{ev}, state); err != nil {
		t.Fatal(err)
	}
	count, err := CountPgauditEventsByEventID(ctx, db, ev.EventID)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("count=%d want 1", count)
	}
}
