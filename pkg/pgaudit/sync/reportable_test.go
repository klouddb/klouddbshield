package sync_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
)

func TestFilterReportableCompacts(t *testing.T) {
	ts := time.Date(2026, 9, 1, 6, 0, 0, 0, time.UTC)
	events := []pgaudit.PgauditEvent{
		{
			EventID: "sel-1", Timestamp: ts, User: "app", Host: "h1",
			Action: "SELECT", Statement: "SELECT 1",
		},
		{
			EventID: "priv-1", Timestamp: ts, User: "postgres", Host: "h1",
			Action: "SELECT", Statement: "SELECT 1", IsPrivileged: true,
		},
		{
			EventID: "role-1", Timestamp: ts, User: "admin", Host: "h1",
			Action: "GRANT", Statement: "GRANT SELECT ON t TO u",
			ActivityClass: pgaudit.ActivityClassRoleChange,
		},
		{
			EventID: "schema-1", Timestamp: ts, User: "migrator", Host: "h1",
			Action: "CREATE TABLE", Statement: "CREATE TABLE t(id int)",
			ActivityClass: pgaudit.ActivityClassSchemaChange,
		},
		{
			EventID: "both-1", Timestamp: ts, User: "postgres", Host: "h1",
			Action: "CREATE TABLE", Statement: "CREATE TABLE t(id int)",
			ActivityClass: pgaudit.ActivityClassSchemaChange, IsPrivileged: true,
		},
	}

	got := sync.FilterReportableCompacts(events)
	if len(got) != 4 {
		t.Fatalf("reportable=%d want 4", len(got))
	}
	ids := map[string]bool{}
	for _, c := range got {
		ids[c.EventID] = true
		if c.EventID == "priv-1" || c.EventID == "both-1" {
			if c.User != "postgres" {
				t.Fatalf("user=%q want postgres for %s", c.User, c.EventID)
			}
		}
		if c.EventID == "both-1" {
			if !c.IsPrivileged || c.ActivityClass != pgaudit.ActivityClassSchemaChange {
				t.Fatalf("multi-category compact=%+v", c)
			}
		}
	}
	if ids["sel-1"] {
		t.Fatal("irrelevant SELECT must not be reportable")
	}
	for _, id := range []string{"priv-1", "role-1", "schema-1", "both-1"} {
		if !ids[id] {
			t.Fatalf("missing reportable %s", id)
		}
	}
}

func TestFilterStoredCompactsIncludesPiiOnly(t *testing.T) {
	ts := time.Date(2026, 9, 1, 6, 0, 0, 0, time.UTC)
	ev := pgaudit.PgauditEvent{
		EventID: "pii-only", Timestamp: ts, User: "app", Host: "h1",
		Action: "SELECT", Statement: `SELECT phone FROM customers`,
		IsPiiAccess: true, PiiColumns: "customers.phone",
	}
	got := sync.FilterStoredCompacts([]pgaudit.PgauditEvent{ev})
	if len(got) != 1 || !got[0].IsPiiAccess || got[0].ToPgauditEvent().ReportClass != pgaudit.ReportClassPiiAccess {
		t.Fatalf("got=%+v", got)
	}
	if len(sync.FilterReportableCompacts([]pgaudit.PgauditEvent{ev})) != 0 {
		t.Fatal("PII-only must stay out of FilterReportableCompacts")
	}
}

func TestFilterReportableCompactsLegacyReportClass(t *testing.T) {
	ev := pgaudit.PgauditEvent{
		EventID: "legacy-priv", User: "postgres",
		Action: "SELECT", Statement: "SELECT 1",
		ReportClass: pgaudit.ReportClassPrivileged,
	}
	if !analyze.IsReportable(ev) {
		t.Fatal("legacy ReportClass privileged must be reportable")
	}
	got := sync.FilterReportableCompacts([]pgaudit.PgauditEvent{ev})
	if len(got) != 1 || !got[0].IsPrivileged {
		t.Fatalf("got=%+v", got)
	}
}

func TestDrainCursorAdvancesPastDiscardedEvents(t *testing.T) {
	// 10 source events; only 3 reportable. Cursor must advance past all 10.
	base := time.Date(2026, 9, 1, 6, 0, 0, 0, time.UTC)
	source := make([]pgaudit.PgauditEvent, 0, 10)
	for i := 0; i < 10; i++ {
		ev := pgaudit.PgauditEvent{
			EventID:        sync.GenerateEventID("tgt", "sess", int64(i+1), 1, 0),
			Timestamp:      base.Add(time.Duration(i) * time.Second),
			LogTime:        base.Add(time.Duration(i) * time.Second),
			SessionID:      "sess",
			SessionLineNum: int64(i + 1),
			User:           "app_user",
			Host:           "db1",
			Action:         "SELECT",
			Statement:      "SELECT 1",
		}
		switch i {
		case 1:
			ev.IsPrivileged = true
			ev.User = "postgres"
		case 4:
			ev.ActivityClass = pgaudit.ActivityClassRoleChange
			ev.Action = "GRANT"
			ev.Statement = "GRANT SELECT ON t TO u"
		case 7:
			ev.ActivityClass = pgaudit.ActivityClassSchemaChange
			ev.Action = "CREATE TABLE"
			ev.Statement = "CREATE TABLE t(id int)"
		}
		source = append(source, ev)
	}

	var pushedCompacts []pgaudit.CompactReportEvent
	var pushedCursor sync.CompositeCursor
	res, err := sync.Drain(context.Background(), sync.DrainInput{
		Cursor:     sync.ZeroCursor(),
		BatchSize:  20, // > source size so drain stops after one push
		MaxBatches: 5,
		Fetch: func(context.Context, sync.CompositeCursor, int) (sync.DrainBatch, error) {
			return sync.DrainBatch{Events: source, RowCount: len(source)}, nil
		},
		Push: func(_ context.Context, batch sync.DrainBatch, next sync.CompositeCursor) error {
			pushedCompacts = sync.FilterReportableCompacts(batch.Events)
			pushedCursor = next
			return nil
		},
	})
	if err != nil {
		t.Fatalf("drain: %v", err)
	}
	if len(pushedCompacts) != 3 {
		t.Fatalf("pushed reportable=%d want 3", len(pushedCompacts))
	}
	wantCursor := sync.CursorAfterEvents(source)
	if !pushedCursor.LogTime.Equal(wantCursor.LogTime) ||
		pushedCursor.SessionLineNum != wantCursor.SessionLineNum {
		t.Fatalf("cursor=%+v want=%+v (must pass all 10 source events)", pushedCursor, wantCursor)
	}
	if res.Events != 10 {
		t.Fatalf("source events processed=%d want 10", res.Events)
	}
}

func TestDrainEmptyReportableStillAdvancesCursor(t *testing.T) {
	base := time.Date(2026, 9, 1, 7, 0, 0, 0, time.UTC)
	source := make([]pgaudit.PgauditEvent, 0, 5)
	for i := 0; i < 5; i++ {
		source = append(source, pgaudit.PgauditEvent{
			EventID:        sync.GenerateEventID("tgt", "sess", int64(i+1), 1, 0),
			Timestamp:      base.Add(time.Duration(i) * time.Second),
			LogTime:        base.Add(time.Duration(i) * time.Second),
			SessionID:      "sess",
			SessionLineNum: int64(i + 1),
			User:           "app",
			Action:         "SELECT",
			Statement:      "SELECT 1",
		})
	}
	var pushed []pgaudit.CompactReportEvent
	var nextCur sync.CompositeCursor
	_, err := sync.Drain(context.Background(), sync.DrainInput{
		Cursor:     sync.ZeroCursor(),
		BatchSize:  10, // > source size so drain stops after one push
		MaxBatches: 3,
		Fetch: func(context.Context, sync.CompositeCursor, int) (sync.DrainBatch, error) {
			return sync.DrainBatch{Events: source, RowCount: 5}, nil
		},
		Push: func(_ context.Context, batch sync.DrainBatch, next sync.CompositeCursor) error {
			pushed = sync.FilterReportableCompacts(batch.Events)
			nextCur = next
			return nil
		},
	})
	if err != nil {
		t.Fatalf("drain: %v", err)
	}
	if len(pushed) != 0 {
		t.Fatalf("reportable=%d want 0", len(pushed))
	}
	want := sync.CursorAfterEvents(source)
	if nextCur.SessionLineNum != want.SessionLineNum {
		t.Fatalf("cursor line=%d want %d", nextCur.SessionLineNum, want.SessionLineNum)
	}
}

func TestDrainPushFailureDoesNotAdvanceCursor(t *testing.T) {
	base := time.Date(2026, 9, 1, 8, 0, 0, 0, time.UTC)
	source := []pgaudit.PgauditEvent{{
		EventID: "e1", Timestamp: base, LogTime: base,
		SessionID: "s", SessionLineNum: 1, IsPrivileged: true, User: "postgres",
	}}
	pushErr := errors.New("main-server down")
	start := sync.ZeroCursor()
	res, err := sync.Drain(context.Background(), sync.DrainInput{
		Cursor:     start,
		BatchSize:  10,
		MaxBatches: 5,
		Fetch: func(context.Context, sync.CompositeCursor, int) (sync.DrainBatch, error) {
			return sync.DrainBatch{Events: source, RowCount: 1}, nil
		},
		Push: func(context.Context, sync.DrainBatch, sync.CompositeCursor) error {
			return pushErr
		},
	})
	if !errors.Is(err, pushErr) {
		t.Fatalf("err=%v", err)
	}
	if res.Batches != 0 {
		t.Fatalf("batches=%d want 0 when push fails", res.Batches)
	}
	if res.Cursor.SessionLineNum != start.SessionLineNum {
		t.Fatalf("cursor advanced on failure: %+v", res.Cursor)
	}
}

func TestGenerateEventIDUnchanged(t *testing.T) {
	got := sync.GenerateEventID("postgres:h:5432:db", "sess-abc", 42, 7, 3)
	want := "postgres:h:5432:db:sess-abc:42:7:3"
	if got != want {
		t.Fatalf("event_id=%q want %q", got, want)
	}
}

func TestNormalizeRowsActorFromSessionUserName(t *testing.T) {
	ts := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	rows := []sync.RawAuditRow{{
		LogTime: ts, SessionID: "sess-1", SessionLineNum: 1,
		UserName:    "actual_pg_user",
		StatementID: 1, SubstatementID: 0,
		Statement: sql.NullString{String: "SELECT 1", Valid: true},
		Command:   sql.NullString{String: "SELECT", Valid: true},
	}}
	in := sync.FetchInput{
		TargetID: "tgt", Host: "h",
		Privileged: analyze.PrivilegedContext{
			SuperuserUsers: analyze.BuildSuperuserSet([]string{"actual_pg_user"}),
		},
	}
	events := sync.NormalizeRows(rows, in)
	if len(events) != 1 || events[0].User != "actual_pg_user" {
		t.Fatalf("user=%q want actual_pg_user from session.user_name", events[0].User)
	}
	compact := sync.FilterReportableCompacts(events)
	if len(compact) != 1 || compact[0].User != "actual_pg_user" {
		t.Fatalf("compact user=%v", compact)
	}
}
