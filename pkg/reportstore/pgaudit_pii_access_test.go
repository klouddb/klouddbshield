package reportstore

import (
	"context"
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
)

func TestPiiAccessPersistQueryReportAndDetails(t *testing.T) {
	ctx := context.Background()
	db := openPgauditTestDB(t)
	ts := time.Date(2026, 10, 31, 6, 30, 0, 0, time.UTC)
	state := PgauditSyncStateRow{
		TargetID:           "postgres:vps-host:5432:pgaudit_test",
		LastLogTime:        ts.Format(time.RFC3339),
		LastSessionID:      "s-pii",
		LastSessionLineNum: 3,
	}
	ev := pgaudit.ToCompactReportEvent(pgaudit.PgauditEvent{
		EventID:        "evt-pii-1",
		Timestamp:      ts,
		Host:           "vps-host",
		TargetID:       state.TargetID,
		User:           "appuser",
		Database:       "appdb",
		Action:         "SELECT",
		Statement:      `SELECT email FROM public.users`,
		IsPiiAccess:    true,
		PiiColumns:     "public.users.email",
		ReportClass:    pgaudit.ReportClassPiiAccess,
		LogTime:        ts,
		SessionID:      "s-pii",
		SessionLineNum: 3,
	})
	rollups := pgauditdaily.IngestFromDeltas(pgauditdaily.AggregateReportable([]pgaudit.CompactReportEvent{ev}))
	if len(rollups.Summaries) != 1 || rollups.Summaries[0].PiiAccessCount != 1 {
		t.Fatalf("rollups=%+v", rollups.Summaries)
	}
	if err := PersistPgauditDailyRollups(ctx, db, "vps-host", rollups, []pgaudit.PgauditEvent{ev.ToPgauditEvent()}, state); err != nil {
		t.Fatal(err)
	}

	counts, err := CountPgauditCategoriesFromDaily(ctx, db, "vps-host", "2026-10-31", "2026-10-31")
	if err != nil {
		t.Fatal(err)
	}
	if counts.PiiAccess != 1 || counts.Privileged != 0 {
		t.Fatalf("counts=%+v", counts)
	}

	report, err := QueryPgauditDailyReport(ctx, db, PgauditDailyReportFilter{
		ReportClass: pgaudit.ReportClassPiiAccess,
		From:        "2026-10-31",
		To:          "2026-10-31",
		Host:        "vps-host",
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Total != 1 || len(report.PiiUsers) != 1 || report.PiiUsers[0].UserName != "appuser" {
		t.Fatalf("report=%+v users=%+v", report.Total, report.PiiUsers)
	}

	utcStart, utcEnd, _, _, err := pgauditdaily.ParseISTDateRange("2026-10-31", "2026-10-31")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := ListPgauditEvents(ctx, db, PgauditEventFilter{
		ReportClass: pgaudit.ReportClassPiiAccess,
		From:        utcStart,
		ToExclusive: utcEnd,
		Page:        1,
		PageSize:    10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].PiiColumns != "public.users.email" {
		t.Fatalf("details=%+v", rows)
	}
}
