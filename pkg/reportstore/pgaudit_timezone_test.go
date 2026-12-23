package reportstore

import (
	"context"
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
)

func TestPgauditSettingsDefaultAndSave(t *testing.T) {
	ctx := context.Background()
	db := openPgauditTestDB(t)

	got, err := GetPgauditSettings(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if got.Timezone != pgauditdaily.DefaultTimezoneName {
		t.Fatalf("default timezone=%q", got.Timezone)
	}
	if err := PutPgauditSettings(ctx, db, PgauditSettings{Timezone: "UTC"}); err != nil {
		t.Fatal(err)
	}
	got, err = GetPgauditSettings(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if got.Timezone != "UTC" {
		t.Fatalf("saved timezone=%q", got.Timezone)
	}
	if err := PutPgauditSettings(ctx, db, PgauditSettings{Timezone: "Not/AZone"}); err == nil {
		t.Fatal("expected invalid timezone error")
	}
}

func TestQueryPgauditDailyReportUsesSavedTimezone(t *testing.T) {
	ctx := context.Background()
	db := openPgauditTestDB(t)
	ts := time.Date(2026, 10, 30, 20, 0, 0, 0, time.UTC) // 2026-10-31 IST, 2026-10-30 UTC
	ev := testPgauditEvent("evt-tz-1")
	ev.Timestamp = ts
	ev.LogTime = ts
	ev.Host = "vps-host"
	ev.TargetID = "postgres:vps-host:5432:pgaudit_test"
	ev.User = "postgres"
	ev.IsPrivileged = true
	ev.ReportClass = pgaudit.ReportClassPrivileged
	state := PgauditSyncStateRow{
		TargetID:           ev.TargetID,
		LastLogTime:        ts.Format(time.RFC3339),
		LastSessionID:      "s-tz",
		LastSessionLineNum: 1,
	}
	rollups := pgauditdaily.DailyRollups{
		Summaries: []pgauditdaily.DailySummaryIngest{{
			SummaryDate:     "2026-10-31",
			EventCount:      1,
			PrivilegedCount: 1,
		}},
	}
	if err := PersistPgauditDailyRollups(ctx, db, "vps-host", rollups, []pgaudit.PgauditEvent{ev}, state); err != nil {
		t.Fatal(err)
	}

	ist, err := QueryPgauditDailyReport(ctx, db, PgauditDailyReportFilter{
		ReportClass: pgaudit.ReportClassPrivileged,
		From:        "2026-10-31",
		To:          "2026-10-31",
		Host:        "vps-host",
	})
	if err != nil {
		t.Fatal(err)
	}
	if ist.Timezone != pgauditdaily.DefaultTimezoneName || ist.Total != 1 {
		t.Fatalf("default IST report=%+v", ist)
	}

	if err := PutPgauditSettings(ctx, db, PgauditSettings{Timezone: "UTC"}); err != nil {
		t.Fatal(err)
	}
	utcWrongDay, err := QueryPgauditDailyReport(ctx, db, PgauditDailyReportFilter{
		ReportClass: pgaudit.ReportClassPrivileged,
		From:        "2026-10-31",
		To:          "2026-10-31",
		Host:        "vps-host",
	})
	if err != nil {
		t.Fatal(err)
	}
	if utcWrongDay.Timezone != "UTC" || utcWrongDay.Total != 0 {
		t.Fatalf("UTC report on IST day=%+v", utcWrongDay)
	}
	utcDay, err := QueryPgauditDailyReport(ctx, db, PgauditDailyReportFilter{
		ReportClass: pgaudit.ReportClassPrivileged,
		From:        "2026-10-30",
		To:          "2026-10-30",
		Host:        "vps-host",
	})
	if err != nil {
		t.Fatal(err)
	}
	if utcDay.Total != 1 || len(utcDay.PrivilegedUsers) != 1 || utcDay.PrivilegedUsers[0].UserName != "postgres" {
		t.Fatalf("UTC regrouped report=%+v", utcDay)
	}

	counts, err := CountPgauditEventCategories(ctx, db, "vps-host", "2026-10-30", "2026-10-30")
	if err != nil {
		t.Fatal(err)
	}
	if counts.Privileged != 1 || counts.Total != 1 {
		t.Fatalf("UTC category counts=%+v", counts)
	}
}
