package reportstore

import (
	"context"
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
)

func TestPersistPgauditDailyRollupsIdempotent(t *testing.T) {
	ctx := context.Background()
	db := openPgauditTestDB(t)
	state := PgauditSyncStateRow{
		TargetID:           "postgres:vps-host:5432:pgaudit_test",
		LastLogTime:        "2026-10-31T10:00:00Z",
		LastSessionID:      "s1",
		LastSessionLineNum: 9,
	}
	rollups := pgauditdaily.DailyRollups{
		Summaries: []pgauditdaily.DailySummaryIngest{{
			SummaryDate:     "2026-10-31",
			EventCount:      5,
			PrivilegedCount: 5,
		}},
		Users: []pgauditdaily.DailyUserIngest{{
			SummaryDate: "2026-10-31",
			ReportClass: pgaudit.ReportClassPrivileged,
			UserName:    "postgres",
			Count:       5,
		}},
	}
	if err := PersistPgauditDailyRollups(ctx, db, "vps-host", rollups, nil, state); err != nil {
		t.Fatal(err)
	}
	if err := PersistPgauditDailyRollups(ctx, db, "vps-host", rollups, nil, state); err != nil {
		t.Fatal(err)
	}
	counts, err := CountPgauditCategoriesFromDaily(ctx, db, "vps-host", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if counts.Privileged != 5 || counts.Total != 5 {
		t.Fatalf("counts=%+v want privileged=5 total=5 (no double count)", counts)
	}
}

func TestCountPgauditCategoriesFromDailyDateRange(t *testing.T) {
	ctx := context.Background()
	db := openPgauditTestDB(t)
	state := PgauditSyncStateRow{
		TargetID:    "postgres:vps-host:5432:pgaudit_test",
		LastLogTime: "2026-10-31T10:00:00Z",
	}
	rollups := pgauditdaily.DailyRollups{
		Summaries: []pgauditdaily.DailySummaryIngest{
			{SummaryDate: "2026-10-22", EventCount: 10, PrivilegedCount: 10, RoleChangeCount: 4},
			{SummaryDate: "2026-10-31", EventCount: 3, PrivilegedCount: 3, RoleChangeCount: 1},
		},
	}
	if err := PersistPgauditDailyRollups(ctx, db, "vps-host", rollups, nil, state); err != nil {
		t.Fatal(err)
	}
	all, err := CountPgauditCategoriesFromDaily(ctx, db, "vps-host", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if all.Total != 13 || all.RoleChange != 5 {
		t.Fatalf("all-time counts=%+v", all)
	}
	inRange, err := CountPgauditCategoriesFromDaily(ctx, db, "vps-host", "2026-10-22", "2026-10-25")
	if err != nil {
		t.Fatal(err)
	}
	if inRange.Total != 10 || inRange.RoleChange != 4 {
		t.Fatalf("range counts=%+v want total=10 role=4", inRange)
	}
	outRange, err := CountPgauditCategoriesFromDaily(ctx, db, "vps-host", "2026-10-31", "2026-10-31")
	if err != nil {
		t.Fatal(err)
	}
	if outRange.Total != 3 || outRange.RoleChange != 1 {
		t.Fatalf("single day counts=%+v", outRange)
	}
}

func TestQueryPgauditDailyReportZeroFill(t *testing.T) {
	ctx := context.Background()
	db := openPgauditTestDB(t)
	state := PgauditSyncStateRow{
		TargetID:    "postgres:vps-host:5432:pgaudit_test",
		LastLogTime: "2026-10-23T00:00:00Z",
	}
	if err := PersistPgauditDailyRollups(ctx, db, "vps-host", pgauditdaily.DailyRollups{
		Summaries: []pgauditdaily.DailySummaryIngest{{
			SummaryDate:     "2026-10-22",
			EventCount:      3,
			PrivilegedCount: 3,
		}},
	}, nil, state); err != nil {
		t.Fatal(err)
	}
	rep, err := QueryPgauditDailyReport(ctx, db, PgauditDailyReportFilter{
		ReportClass: pgaudit.ReportClassPrivileged,
		From:        "2026-10-22",
		To:          "2026-10-31",
		Host:        "vps-host",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Series) != 10 {
		t.Fatalf("series=%d want 10", len(rep.Series))
	}
	if rep.Series[0].Count != 3 || rep.Total != 3 {
		t.Fatalf("first=%d total=%d", rep.Series[0].Count, rep.Total)
	}
	if rep.Series[1].Count != 0 {
		t.Fatalf("day 2 should be 0, got %d", rep.Series[1].Count)
	}
}

func TestDailyApprovalRoundTrip(t *testing.T) {
	ctx := context.Background()
	db := openPgauditTestDB(t)
	state := PgauditSyncStateRow{TargetID: "t1", LastLogTime: time.Now().UTC().Format(time.RFC3339)}
	if err := PersistPgauditDailyRollups(ctx, db, "vps-host", pgauditdaily.DailyRollups{
		Summaries: []pgauditdaily.DailySummaryIngest{{SummaryDate: "2026-10-31", EventCount: 1, PrivilegedCount: 1}},
	}, nil, state); err != nil {
		t.Fatal(err)
	}
	if err := PutPgauditDailyApproval(ctx, db, PgauditDailyApprovalRow{
		TargetID:    "t1",
		SummaryDate: "2026-10-31",
		ReportClass: pgaudit.ReportClassPrivileged,
		Status:      pgaudit.ApprovalStatusApproved,
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	rep, err := QueryPgauditDailyReport(ctx, db, PgauditDailyReportFilter{
		ReportClass: pgaudit.ReportClassPrivileged,
		From:        "2026-10-31",
		To:          "2026-10-31",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Series) != 1 || rep.Series[0].Approval == nil || rep.Series[0].Approval.Status != pgaudit.ApprovalStatusApproved {
		t.Fatalf("approval not attached: %+v", rep.Series)
	}
}

func TestQueryPgauditDailyReportRoleAndSchemaBlocks(t *testing.T) {
	ctx := context.Background()
	db := openPgauditTestDB(t)
	state := PgauditSyncStateRow{
		TargetID:    "postgres:vps-host:5432:pgaudit_test",
		LastLogTime: "2026-10-31T10:00:00Z",
	}
	if err := PersistPgauditDailyRollups(ctx, db, "vps-host", pgauditdaily.DailyRollups{
		Summaries: []pgauditdaily.DailySummaryIngest{{
			SummaryDate:       "2026-10-31",
			EventCount:        4,
			RoleChangeCount:   3,
			SchemaChangeCount: 1,
		}},
		Actions: []pgauditdaily.DailyActionIngest{
			{SummaryDate: "2026-10-31", ReportClass: pgaudit.ReportClassRoleChange, Action: "GRANT", Count: 2},
			{SummaryDate: "2026-10-31", ReportClass: pgaudit.ReportClassRoleChange, Action: "ALTER ROLE", Count: 1},
			{SummaryDate: "2026-10-31", ReportClass: pgaudit.ReportClassSchemaChange, Action: "CREATE TABLE", Count: 1},
		},
		Users: []pgauditdaily.DailyUserIngest{
			{SummaryDate: "2026-10-31", ReportClass: pgaudit.ReportClassRoleChange, UserName: "admin", Action: "GRANT", Count: 2},
			{SummaryDate: "2026-10-31", ReportClass: pgaudit.ReportClassRoleChange, UserName: "admin", Action: "ALTER ROLE", Count: 1},
		},
	}, nil, state); err != nil {
		t.Fatal(err)
	}

	role, err := QueryPgauditDailyReport(ctx, db, PgauditDailyReportFilter{
		ReportClass: pgaudit.ReportClassRoleChange,
		From:        "2026-10-31",
		To:          "2026-10-31",
		Host:        "vps-host",
	})
	if err != nil {
		t.Fatal(err)
	}
	if role.Total != 3 || len(role.RoleActions) != 5 {
		t.Fatalf("role report=%+v", role)
	}
	if len(role.RoleUsers) != 1 || role.RoleUsers[0].UserName != "admin" ||
		role.RoleUsers[0].GrantCount != 2 || role.RoleUsers[0].AlterCount != 1 || role.RoleUsers[0].Count != 3 {
		t.Fatalf("role users=%+v", role.RoleUsers)
	}

	schema, err := QueryPgauditDailyReport(ctx, db, PgauditDailyReportFilter{
		ReportClass: pgaudit.ReportClassSchemaChange,
		From:        "2026-10-31",
		To:          "2026-10-31",
		Host:        "vps-host",
	})
	if err != nil {
		t.Fatal(err)
	}
	if schema.Total != 1 || len(schema.SchemaActions) != 4 {
		t.Fatalf("schema report=%+v", schema)
	}
	foundCreate := false
	for _, a := range schema.SchemaActions {
		if a.Action == "CREATE TABLE" && a.Count == 1 {
			foundCreate = true
		}
	}
	if !foundCreate {
		t.Fatalf("missing CREATE TABLE: %+v", schema.SchemaActions)
	}
}
