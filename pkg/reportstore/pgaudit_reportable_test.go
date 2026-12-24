package reportstore

import (
	"context"
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

func TestPersistReportableOnlyControlledBatch(t *testing.T) {
	ctx := context.Background()
	db := openPgauditTestDB(t)
	ts := time.Date(2026, 9, 1, 6, 0, 0, 0, time.UTC)
	host := "db1.example.com"
	targetID := "postgres:db1.example.com:5432:app"

	events := []pgaudit.PgauditEvent{
		{
			EventID: "evt-select", Timestamp: ts, Host: host, TargetID: targetID,
			User: "app_reader", Action: "SELECT", Statement: "SELECT 1 FROM t",
			Object: "public.t", Database: "app",
		},
		{
			EventID: "evt-priv", Timestamp: ts.Add(time.Second), Host: host, TargetID: targetID,
			User: "postgres", Action: "SELECT", Statement: "SELECT * FROM pg_roles",
			Object: "pg_roles", Database: "app", IsPrivileged: true,
		},
		{
			EventID: "evt-role", Timestamp: ts.Add(2 * time.Second), Host: host, TargetID: targetID,
			User: "security_admin", Action: "GRANT", Statement: "GRANT SELECT ON t TO reader",
			Object: "public.t", Database: "app", ActivityClass: pgaudit.ActivityClassRoleChange,
		},
		{
			EventID: "evt-schema", Timestamp: ts.Add(3 * time.Second), Host: host, TargetID: targetID,
			User: "migrator", Action: "CREATE TABLE", Statement: "CREATE TABLE public.orders(id int)",
			Object: "public.orders", Database: "app", ActivityClass: pgaudit.ActivityClassSchemaChange,
		},
		{
			EventID: "evt-both", Timestamp: ts.Add(4 * time.Second), Host: host, TargetID: targetID,
			User: "postgres", Action: "CREATE TABLE", Statement: "CREATE TABLE public.audit(id int)",
			Object: "public.audit", Database: "app",
			ActivityClass: pgaudit.ActivityClassSchemaChange, IsPrivileged: true,
		},
	}

	state := PgauditSyncStateRow{
		TargetID:                    targetID,
		LastLogTime:                 ts.Add(4 * time.Second).Format(time.RFC3339),
		LastSessionID:               "sess-batch",
		LastSessionLineNum:          5,
		LastSuccessfulCollectorSync: ts.Add(5 * time.Second).Format(time.RFC3339),
		LastCollectedEventTimestamp: ts.Add(4 * time.Second).Format(time.RFC3339),
		ReadinessStatus:             string(pgaudit.ReadinessReady),
	}
	if err := PersistPgauditIngestAtomic(ctx, db, events, state); err != nil {
		t.Fatal(err)
	}

	total, err := CountPgauditEvents(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if total != 4 {
		t.Fatalf("stored=%d want 4 reportable (SELECT discarded)", total)
	}
	if n, _ := CountPgauditEventsByEventID(ctx, db, "evt-select"); n != 0 {
		t.Fatal("irrelevant SELECT must not be stored")
	}

	// Compact storage: lineage columns empty on new rows.
	var sessionID, logTime string
	err = db.QueryRowContext(ctx, `
		SELECT session_id, log_time FROM pgaudit_events WHERE event_id = ?
	`, "evt-both").Scan(&sessionID, &logTime)
	if err != nil {
		t.Fatal(err)
	}
	if sessionID != "" || logTime != "" {
		t.Fatalf("expected empty lineage on compact store; session=%q log_time=%q", sessionID, logTime)
	}

	var userName string
	err = db.QueryRowContext(ctx, `SELECT user_name FROM pgaudit_events WHERE event_id = ?`, "evt-both").Scan(&userName)
	if err != nil {
		t.Fatal(err)
	}
	if userName != "postgres" {
		t.Fatalf("user_name=%q want postgres (session actor)", userName)
	}

	priv, err := ListPgauditEvents(ctx, db, PgauditEventFilter{ReportClass: pgaudit.ReportClassPrivileged, Page: 1, PageSize: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(priv) != 2 {
		t.Fatalf("privileged list=%d want 2 (evt-priv + evt-both)", len(priv))
	}

	role, err := ListPgauditEvents(ctx, db, PgauditEventFilter{ReportClass: pgaudit.ReportClassRoleChange, Page: 1, PageSize: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(role) != 1 || role[0].EventID != "evt-role" {
		t.Fatalf("role list=%+v", role)
	}

	schema, err := ListPgauditEvents(ctx, db, PgauditEventFilter{ReportClass: pgaudit.ReportClassSchemaChange, Page: 1, PageSize: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(schema) != 2 {
		t.Fatalf("schema list=%d want 2 (evt-schema + evt-both)", len(schema))
	}
	foundBoth := false
	for _, row := range schema {
		if row.EventID == "evt-both" {
			foundBoth = true
			if row.UserName != "postgres" {
				t.Fatalf("schema both user=%q", row.UserName)
			}
		}
	}
	if !foundBoth {
		t.Fatal("multi-category event missing from schema list")
	}

	counts, err := CountPgauditEventCategories(ctx, db, host, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if counts.Privileged != 2 || counts.RoleChange != 1 || counts.SchemaChange != 2 {
		t.Fatalf("counts=%+v", counts)
	}

	// Sync state advanced even though one event was discarded.
	gotState, err := GetPgauditSyncState(ctx, db, targetID)
	if err != nil || gotState == nil {
		t.Fatalf("sync state: %v %+v", err, gotState)
	}
	if gotState.LastSessionLineNum != 5 {
		t.Fatalf("cursor line=%d want 5", gotState.LastSessionLineNum)
	}

	// Approvals still key off event_id.
	if err := UpsertPgauditApproval(ctx, db, PgauditApprovalRow{
		EventID: "evt-both", Status: pgaudit.ApprovalStatusPending,
		UpdatedAt: ts.Format(time.RFC3339), UpdatedBy: "tester",
	}); err != nil {
		t.Fatal(err)
	}
	listed, err := ListPgauditEvents(ctx, db, PgauditEventFilter{ReportClass: pgaudit.ReportClassPrivileged, Page: 1, PageSize: 50})
	if err != nil {
		t.Fatal(err)
	}
	ok := false
	for _, row := range listed {
		if row.EventID == "evt-both" && row.ApprovalStatus == pgaudit.ApprovalStatusPending {
			ok = true
		}
	}
	if !ok {
		t.Fatal("approval join failed for compact event_id")
	}

	// Dedup
	if err := PersistPgauditIngestAtomic(ctx, db, events, state); err != nil {
		t.Fatal(err)
	}
	total, err = CountPgauditEvents(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if total != 4 {
		t.Fatalf("after dedup stored=%d want 4", total)
	}
}

func TestPersistEmptyReportableUpdatesSyncState(t *testing.T) {
	ctx := context.Background()
	db := openPgauditTestDB(t)
	state := PgauditSyncStateRow{
		TargetID:           "postgres:h:5432:db",
		LastLogTime:        "2026-09-01T06:00:00Z",
		LastSessionID:      "sess",
		LastSessionLineNum: 100,
		ReadinessStatus:    string(pgaudit.ReadinessReady),
	}
	// Only irrelevant events — nothing stored, cursor still upserted.
	events := []pgaudit.PgauditEvent{{
		EventID: "noise", User: "app", Action: "SELECT", Statement: "SELECT 1",
	}}
	if err := PersistPgauditIngestAtomic(ctx, db, events, state); err != nil {
		t.Fatal(err)
	}
	total, _ := CountPgauditEvents(ctx, db)
	if total != 0 {
		t.Fatalf("stored=%d want 0", total)
	}
	got, err := GetPgauditSyncState(ctx, db, state.TargetID)
	if err != nil || got == nil || got.LastSessionLineNum != 100 {
		t.Fatalf("sync state not advanced: %+v err=%v", got, err)
	}
}
