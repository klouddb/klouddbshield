package service_test

import (
	"context"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/mainserver/service"
	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
	"github.com/klouddb/klouddbshield/pkg/reportstore"
	"github.com/klouddb/klouddbshield/pkg/repository/sqlite"
)

func openPgauditServiceTest(t *testing.T) *service.Service {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "pgaudit-api.db")
	repo, err := sqlite.Open(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	return service.New(repo)
}

func seedPgauditEvent(t *testing.T, svc *service.Service, eventID, user, reportClass string, ts time.Time) {
	t.Helper()
	ctx := context.Background()
	ev := pgaudit.PgauditEvent{
		EventID:        eventID,
		Timestamp:      ts,
		Host:           "db1.example.com",
		TargetID:       "postgres:db1.example.com:5434:pgaudit_test",
		User:           user,
		Database:       "pgaudit_test",
		SessionID:      "sess-1",
		LogTime:        ts,
		SessionLineNum: 1,
		Action:         "DDL",
		Statement:      "CREATE TABLE t(id int)",
		ReportClass:    reportClass,
	}
	if err := svc.Repo.PersistPgauditEventsBatch(ctx, []pgaudit.PgauditEvent{ev}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Repo.UpsertPgauditSyncState(ctx, reportstore.PgauditSyncStateRow{
		TargetID:           ev.TargetID,
		LastLogTime:        ts.Format(time.RFC3339),
		LastSessionID:      "sess-1",
		LastSessionLineNum: 1,
		ReadinessStatus:    string(pgaudit.ReadinessNotConfigured),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPgauditSummaryAndReadiness(t *testing.T) {
	svc := openPgauditServiceTest(t)
	ts := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	seedPgauditEvent(t, svc, "evt-api-1", "postgres", pgaudit.ReportClassPrivileged, ts)

	summary, err := svc.PgauditSummary(context.Background(), "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !summary.Available || summary.Total < 1 {
		t.Fatalf("summary=%+v", summary)
	}

	readiness, err := svc.PgauditReadiness(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !readiness.Available || len(readiness.Hosts) != 1 {
		t.Fatalf("readiness=%+v", readiness)
	}
	if readiness.Hosts[0].ReadinessStatus != string(pgaudit.ReadinessNotConfigured) {
		t.Fatalf("status=%q", readiness.Hosts[0].ReadinessStatus)
	}
}

func TestPgauditReadinessAnalyzerLagFields(t *testing.T) {
	svc := openPgauditServiceTest(t)
	ctx := context.Background()
	processed := time.Date(2026, 9, 9, 10, 18, 42, 0, time.UTC)
	source := time.Date(2026, 9, 9, 10, 30, 15, 0, time.UTC)
	if err := svc.Repo.UpsertPgauditSyncState(ctx, reportstore.PgauditSyncStateRow{
		TargetID:                    "postgres:db1.example.com:5434:pgaudit_test",
		LastLogTime:                 processed.Format(time.RFC3339),
		LastSuccessfulCollectorSync: time.Now().UTC().Format(time.RFC3339),
		LastCollectedEventTimestamp: processed.Format(time.RFC3339),
		ReadinessStatus:             string(pgaudit.ReadinessReady),
		LastAnalyzedLogTime:         processed.Format(time.RFC3339),
		LastSourceAuditTimestamp:    source.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}

	readiness, err := svc.PgauditReadiness(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(readiness.Hosts) != 1 {
		t.Fatalf("hosts=%d", len(readiness.Hosts))
	}
	h := readiness.Hosts[0]
	if h.LastAnalyzedLogTime != processed.Format(time.RFC3339) {
		t.Fatalf("last_analyzed_log_time=%q", h.LastAnalyzedLogTime)
	}
	if h.LastSourceAuditTimestamp != source.Format(time.RFC3339) {
		t.Fatalf("last_source_audit_timestamp=%q", h.LastSourceAuditTimestamp)
	}
	if h.AnalyzerLagSeconds == nil || *h.AnalyzerLagSeconds != 693 {
		t.Fatalf("analyzer_lag_seconds=%v want 693", h.AnalyzerLagSeconds)
	}

	// Missing source → null lag (not 0).
	if err := svc.Repo.UpsertPgauditSyncState(ctx, reportstore.PgauditSyncStateRow{
		TargetID:            "postgres:db2.example.com:5434:pgaudit_test",
		LastAnalyzedLogTime: processed.Format(time.RFC3339),
		ReadinessStatus:     string(pgaudit.ReadinessReady),
	}); err != nil {
		t.Fatal(err)
	}
	readiness, err = svc.PgauditReadiness(ctx, "db2.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(readiness.Hosts) != 1 {
		t.Fatalf("hosts=%+v", readiness.Hosts)
	}
	if readiness.Hosts[0].AnalyzerLagSeconds != nil {
		t.Fatalf("expected null lag, got %v", *readiness.Hosts[0].AnalyzerLagSeconds)
	}
}

func TestPgauditEventsFilterUserAndDate(t *testing.T) {
	svc := openPgauditServiceTest(t)
	ts := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	seedPgauditEvent(t, svc, "evt-api-2", "shield_admin", pgaudit.ReportClassRoleChange, ts)

	filter, err := service.ParsePgauditListFilter(service.PgauditListFilter{
		User:     "shield_admin",
		From:     "2026-03-15T11:00:00Z",
		To:       "2026-03-15T13:00:00Z",
		Page:     1,
		PageSize: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	filter.ReportClass = pgaudit.ReportClassRoleChange

	resp, err := svc.PgauditEvents(context.Background(), filter)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Available || resp.Total != 1 || len(resp.Items) != 1 {
		t.Fatalf("resp=%+v", resp)
	}
	if resp.Items[0].User != "shield_admin" {
		t.Fatalf("user=%q", resp.Items[0].User)
	}
}

func TestPutPgauditApproval(t *testing.T) {
	svc := openPgauditServiceTest(t)
	ts := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	seedPgauditEvent(t, svc, "evt-api-3", "postgres", pgaudit.ReportClassSchemaChange, ts)

	for _, status := range []string{
		pgaudit.ApprovalStatusApproved,
		pgaudit.ApprovalStatusPending,
		pgaudit.ApprovalStatusNotRequired,
	} {
		resp, err := svc.PutPgauditApproval(context.Background(), "evt-api-3", service.PgauditApprovalPutRequest{
			Status: status,
		})
		if err != nil {
			t.Fatalf("status %s: %v", status, err)
		}
		if resp.Approval.Status != status {
			t.Fatalf("status %s: approval=%+v", status, resp.Approval)
		}
	}

	_, err := svc.PutPgauditApproval(context.Background(), "missing-event", service.PgauditApprovalPutRequest{
		Status: pgaudit.ApprovalStatusPending,
	})
	if err == nil {
		t.Fatal("expected not found")
	}
}

func TestParsePgauditListFilterBadTimestamp(t *testing.T) {
	_, err := service.ParsePgauditListFilter(service.PgauditListFilter{From: "not-a-date"})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestParsePgauditListFilterPageSizeCap(t *testing.T) {
	f, err := service.ParsePgauditListFilter(service.PgauditListFilter{PageSize: 500})
	if err != nil {
		t.Fatal(err)
	}
	if f.PageSize != 200 {
		t.Fatalf("page_size=%d want 200", f.PageSize)
	}
}

func TestPgauditEventsNotConfigured(t *testing.T) {
	svc := openPgauditServiceTest(t)
	resp, err := svc.PgauditEvents(context.Background(), reportstore.PgauditEventFilter{
		Page:     1,
		PageSize: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Available {
		t.Fatalf("resp=%+v", resp)
	}
	if len(resp.Items) != 0 {
		t.Fatalf("items=%d", len(resp.Items))
	}
}

func TestPutPgauditApprovalInvalidStatus(t *testing.T) {
	svc := openPgauditServiceTest(t)
	ts := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	seedPgauditEvent(t, svc, "evt-api-bad-status", "postgres", pgaudit.ReportClassSchemaChange, ts)
	_, err := svc.PutPgauditApproval(context.Background(), "evt-api-bad-status", service.PgauditApprovalPutRequest{
		Status: "invalid",
	})
	if err == nil {
		t.Fatal("expected invalid status error")
	}
}

func TestPgauditDailyReportPiiAccess(t *testing.T) {
	svc := openPgauditServiceTest(t)
	ctx := context.Background()
	ts := time.Date(2026, 10, 31, 6, 30, 0, 0, time.UTC)
	state := reportstore.PgauditSyncStateRow{
		TargetID:           "postgres:vps-host:5432:pgaudit_test",
		LastLogTime:        ts.Format(time.RFC3339),
		LastSessionID:      "s-pii-api",
		LastSessionLineNum: 1,
		ReadinessStatus:    string(pgaudit.ReadinessReady),
	}
	compact := pgaudit.ToCompactReportEvent(pgaudit.PgauditEvent{
		EventID:        "evt-pii-api",
		Timestamp:      ts,
		Host:           "vps-host",
		TargetID:       state.TargetID,
		User:           "reader",
		Database:       "appdb",
		Action:         "SELECT",
		Statement:      `SELECT phone FROM customers`,
		IsPiiAccess:    true,
		PiiColumns:     "customers.phone",
		ReportClass:    pgaudit.ReportClassPiiAccess,
		LogTime:        ts,
		SessionID:      "s-pii-api",
		SessionLineNum: 1,
	})
	rollups := pgauditdaily.IngestFromDeltas(pgauditdaily.AggregateReportable([]pgaudit.CompactReportEvent{compact}))
	if err := svc.Repo.PersistPgauditDailyRollups(ctx, "vps-host", rollups, []pgaudit.PgauditEvent{compact.ToPgauditEvent()}, state); err != nil {
		t.Fatal(err)
	}

	resp, err := svc.PgauditDailyReport(ctx, service.PgauditDailyReportFilter{
		ReportClass: pgaudit.ReportClassPiiAccess,
		From:        "2026-10-31",
		To:          "2026-10-31",
		Host:        "vps-host",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Available || resp.Total != 1 {
		t.Fatalf("resp=%+v", resp)
	}
	if len(resp.Details) != 1 || resp.Details[0].PiiColumns != "customers.phone" {
		t.Fatalf("details=%+v", resp.Details)
	}
	if len(resp.PiiUsers) != 1 || resp.PiiUsers[0].User != "reader" {
		t.Fatalf("pii_users=%+v", resp.PiiUsers)
	}
	if resp.DetailsPage != 1 || resp.DetailsPageSize != 200 {
		t.Fatalf("details page=%d size=%d", resp.DetailsPage, resp.DetailsPageSize)
	}
}

func TestPgauditDailyReportDetailsPagination(t *testing.T) {
	svc := openPgauditServiceTest(t)
	ctx := context.Background()
	base := time.Date(2026, 10, 31, 6, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		ts := base.Add(time.Duration(i) * time.Minute)
		seedPgauditEvent(t, svc, "evt-page-"+strconv.Itoa(i), "postgres", pgaudit.ReportClassPrivileged, ts)
	}
	page1, err := svc.PgauditDailyReport(ctx, service.PgauditDailyReportFilter{
		ReportClass:     pgaudit.ReportClassPrivileged,
		From:            "2026-10-31",
		To:              "2026-10-31",
		DetailsPage:     1,
		DetailsPageSize: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if page1.DetailsTotal != 5 || len(page1.Details) != 2 || page1.DetailsPage != 1 || page1.DetailsPageSize != 2 {
		t.Fatalf("page1=%+v len=%d", page1, len(page1.Details))
	}
	if !page1.DetailsTruncated {
		t.Fatal("expected truncated page 1")
	}
	page3, err := svc.PgauditDailyReport(ctx, service.PgauditDailyReportFilter{
		ReportClass:     pgaudit.ReportClassPrivileged,
		From:            "2026-10-31",
		To:              "2026-10-31",
		DetailsPage:     3,
		DetailsPageSize: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(page3.Details) != 1 || page3.DetailsPage != 3 {
		t.Fatalf("page3=%+v", page3)
	}
}
