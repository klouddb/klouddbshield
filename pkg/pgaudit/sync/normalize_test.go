package sync_test

import (
	"database/sql"
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
)

func TestNormalizeRowsUsesResolverAndClassify(t *testing.T) {
	ts := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	rows := []sync.RawAuditRow{{
		LogTime:        ts,
		SessionID:      "sess-1",
		SessionLineNum: 7,
		Message:        sql.NullString{String: "db=sales,user=postgres", Valid: true},
		UserName:       "postgres",
		StatementID:    1,
		SubstatementID: 0,
		Statement:      sql.NullString{String: "CREATE TABLE public.users(id int)", Valid: true},
		Command:        sql.NullString{String: "CREATE TABLE", Valid: true},
		ObjectType:     sql.NullString{String: "TABLE", Valid: true},
		ObjectName:     sql.NullString{String: "public.users", Valid: true},
	}}
	in := sync.FetchInput{
		TargetID:           "postgres:host:5432:db",
		Host:               "host",
		ConfiguredDatabase: "fallback_db",
		PostgresMajor:      16,
		PgAuditVersion:     "16.0",
		Privileged: analyze.PrivilegedContext{
			SuperuserUsers: analyze.BuildSuperuserSet([]string{"postgres"}),
		},
	}
	events := sync.NormalizeRows(rows, in)
	if len(events) != 1 {
		t.Fatalf("events=%d", len(events))
	}
	ev := events[0]
	if ev.Database != "sales" || ev.DatabaseUnavailable {
		t.Fatalf("database=%q unavailable=%t", ev.Database, ev.DatabaseUnavailable)
	}
	// CREATE TABLE by a superuser is still reported as a schema change.
	if ev.ReportClass != pgaudit.ReportClassSchemaChange {
		t.Fatalf("report_class=%q want schema_change", ev.ReportClass)
	}
	wantID := sync.GenerateEventID(in.TargetID, "sess-1", 7, 1, 0)
	if ev.EventID != wantID {
		t.Fatalf("event_id=%q want %q", ev.EventID, wantID)
	}
}

func TestDedupeEventsByEventID(t *testing.T) {
	ev := pgaudit.PgauditEvent{EventID: "dup-1", SessionID: "s1"}
	out := sync.DedupeEventsByEventID([]pgaudit.PgauditEvent{ev, ev, {EventID: "dup-2"}})
	if len(out) != 2 {
		t.Fatalf("len=%d want 2", len(out))
	}
}
