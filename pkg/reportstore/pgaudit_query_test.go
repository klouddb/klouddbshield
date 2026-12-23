package reportstore

import (
	"context"
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

func TestListPgauditEventsFilterAndPagination(t *testing.T) {
	db := openPgauditTestDB(t)
	ctx := context.Background()

	ev1 := testPgauditEvent("evt-query-1")
	ev1.User = "shield_admin"
	ev1.ReportClass = pgaudit.ReportClassPrivileged
	ev1.Timestamp = time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)

	ev2 := testPgauditEvent("evt-query-2")
	ev2.User = "app_user"
	ev2.ReportClass = pgaudit.ReportClassRoleChange
	ev2.Timestamp = time.Date(2026, 3, 15, 11, 0, 0, 0, time.UTC)

	if err := PersistPgauditEventsBatchAtomic(ctx, db, []pgaudit.PgauditEvent{ev1, ev2}); err != nil {
		t.Fatal(err)
	}

	filter := PgauditEventFilter{
		User:        "shield_admin",
		ReportClass: pgaudit.ReportClassPrivileged,
		Page:        1,
		PageSize:    10,
	}
	rows, err := ListPgauditEvents(ctx, db, filter)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].EventID != ev1.EventID {
		t.Fatalf("rows=%+v", rows)
	}

	total, err := CountPgauditEventsFiltered(ctx, db, filter)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 {
		t.Fatalf("total=%d", total)
	}

	fromFilter := PgauditEventFilter{
		From:     time.Date(2026, 3, 15, 10, 30, 0, 0, time.UTC),
		Page:     1,
		PageSize: 50,
	}
	total, err = CountPgauditEventsFiltered(ctx, db, fromFilter)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 {
		t.Fatalf("from filter total=%d want 1", total)
	}
}

func TestListPgauditEventsInvalidSort(t *testing.T) {
	db := openPgauditTestDB(t)
	ctx := context.Background()
	_, err := ListPgauditEvents(ctx, db, PgauditEventFilter{Sort: "bad_column"})
	if err == nil {
		t.Fatal("expected sort error")
	}
}

func TestPgauditConfigured(t *testing.T) {
	db := openPgauditTestDB(t)
	ctx := context.Background()
	ok, err := PgauditConfigured(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("expected not configured on empty db")
	}
	ev := testPgauditEvent("evt-configured")
	if err := PersistPgauditEventsBatchAtomic(ctx, db, []pgaudit.PgauditEvent{ev}); err != nil {
		t.Fatal(err)
	}
	ok, err = PgauditConfigured(ctx, db)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
}
