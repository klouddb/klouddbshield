package reportstore

import (
	"context"
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
)

func TestPersistPgauditDailyRollupsStoresEventDetails(t *testing.T) {
	ctx := context.Background()
	db := openPgauditTestDB(t)
	ts := time.Date(2026, 10, 31, 6, 30, 0, 0, time.UTC)
	state := PgauditSyncStateRow{
		TargetID:           "postgres:vps-host:5432:pgaudit_test",
		LastLogTime:        ts.Format(time.RFC3339),
		LastSessionID:      "s-detail",
		LastSessionLineNum: 1,
	}
	rollups := pgauditdaily.DailyRollups{
		Summaries: []pgauditdaily.DailySummaryIngest{{
			SummaryDate:     "2026-10-31",
			EventCount:      1,
			PrivilegedCount: 1,
		}},
	}
	ev := pgaudit.ToCompactReportEvent(pgaudit.PgauditEvent{
		EventID:        "evt-detail-1",
		Timestamp:      ts,
		Host:           "vps-host",
		TargetID:       state.TargetID,
		User:           "admin",
		Database:       "appdb",
		Action:         "SELECT",
		Object:         "users",
		Statement:      "SELECT * FROM users",
		IsPrivileged:   true,
		ReportClass:    pgaudit.ReportClassPrivileged,
		LogTime:        ts,
		SessionID:      "s-detail",
		SessionLineNum: 1,
	}).ToPgauditEvent()
	if err := PersistPgauditDailyRollups(ctx, db, "vps-host", rollups, []pgaudit.PgauditEvent{ev}, state); err != nil {
		t.Fatal(err)
	}
	if err := PersistPgauditDailyRollups(ctx, db, "vps-host", rollups, []pgaudit.PgauditEvent{ev}, state); err != nil {
		t.Fatal(err)
	}
	n, err := CountPgauditEventsByEventID(ctx, db, "evt-detail-1")
	if err != nil || n != 1 {
		t.Fatalf("event rows=%d err=%v want 1", n, err)
	}
	utcStart, utcEnd, _, _, err := pgauditdaily.ParseISTDateRange("2026-10-31", "2026-10-31")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := ListPgauditEvents(ctx, db, PgauditEventFilter{
		ReportClass: pgaudit.ReportClassPrivileged,
		From:        utcStart,
		ToExclusive: utcEnd,
		Page:        1,
		PageSize:    50,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Statement != "SELECT * FROM users" {
		t.Fatalf("details=%+v", rows)
	}
}
