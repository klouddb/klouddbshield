package reportstore

import (
	"context"
	"database/sql"
	"testing"

	"github.com/google/uuid"
	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

// legacyPgauditRow writes a row the way the pre-migration collector did:
// report_class only, with the new columns left at their defaults.
func legacyPgauditRow(t *testing.T, db *sql.DB, eventID, host, user, action, statement, reportClass string) {
	t.Helper()
	_, err := db.ExecContext(context.Background(), `
		INSERT INTO pgaudit_events (
			id, event_id, target_id, host, timestamp, user_name, application_name,
			database_name, database_unavailable, session_id, statement_id, substatement_id,
			log_time, session_line_num, action, object_type, object_name, statement,
			report_class, activity_class, is_privileged, classifier_version,
			postgres_major, pgaudit_version, synced_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, 0, ?, ?, ?)
	`,
		uuid.NewString(), eventID, "postgres:"+host+":5432:app", host,
		"2026-09-01T06:00:00Z", user, "psql", "app", 0, "sess-1", 1, 0,
		"2026-09-01T06:00:00Z", 1, action, "", "", statement,
		reportClass, 18, "18.0", "2026-09-01T06:00:00Z",
	)
	if err != nil {
		t.Fatalf("insert legacy row %s: %v", eventID, err)
	}
}

func readClassification(t *testing.T, db *sql.DB, eventID string) (activityClass string, isPrivileged, version int) {
	t.Helper()
	err := db.QueryRowContext(context.Background(), `
		SELECT activity_class, is_privileged, classifier_version
		FROM pgaudit_events WHERE event_id = ?
	`, eventID).Scan(&activityClass, &isPrivileged, &version)
	if err != nil {
		t.Fatalf("read %s: %v", eventID, err)
	}
	return activityClass, isPrivileged, version
}

func TestBackfillPgauditClassification(t *testing.T) {
	cases := []struct {
		name             string
		eventID          string
		user             string
		action           string
		statement        string
		reportClass      string
		wantActivity     string
		wantIsPrivileged int
	}{
		{
			name:             "legacy privileged DDL gains schema change",
			eventID:          "legacy-priv-ddl",
			user:             "postgres",
			action:           "CREATE TABLE",
			statement:        "CREATE TABLE public.users(id int)",
			reportClass:      pgaudit.ReportClassPrivileged,
			wantActivity:     pgaudit.ActivityClassSchemaChange,
			wantIsPrivileged: 1,
		},
		{
			name:             "legacy privileged create schema gains schema change",
			eventID:          "legacy-priv-create-schema",
			user:             "postgres",
			action:           "CREATE SCHEMA",
			statement:        "CREATE SCHEMA reporting",
			reportClass:      pgaudit.ReportClassPrivileged,
			wantActivity:     pgaudit.ActivityClassSchemaChange,
			wantIsPrivileged: 1,
		},
		{
			name:             "legacy privileged create view gains schema change",
			eventID:          "legacy-priv-create-view",
			user:             "postgres",
			action:           "CREATE VIEW",
			statement:        "CREATE VIEW v AS SELECT 1",
			reportClass:      pgaudit.ReportClassPrivileged,
			wantActivity:     pgaudit.ActivityClassSchemaChange,
			wantIsPrivileged: 1,
		},
		{
			name:             "legacy privileged non ddl stays privileged only",
			eventID:          "legacy-priv-select",
			user:             "postgres",
			action:           "SELECT",
			statement:        "SELECT * FROM public.users",
			reportClass:      pgaudit.ReportClassPrivileged,
			wantActivity:     "",
			wantIsPrivileged: 1,
		},
		{
			name:             "legacy schema change from normal user",
			eventID:          "legacy-schema-normal",
			user:             "app_user",
			action:           "CREATE TABLE",
			statement:        "CREATE TABLE app.orders(id int)",
			reportClass:      pgaudit.ReportClassSchemaChange,
			wantActivity:     pgaudit.ActivityClassSchemaChange,
			wantIsPrivileged: 0,
		},
		{
			name:             "legacy role change is preserved",
			eventID:          "legacy-role",
			user:             "app_user",
			action:           "GRANT",
			statement:        "GRANT SELECT ON public.users TO reader",
			reportClass:      pgaudit.ReportClassRoleChange,
			wantActivity:     pgaudit.ActivityClassRoleChange,
			wantIsPrivileged: 0,
		},
		{
			name:             "legacy unclassified stays unclassified",
			eventID:          "legacy-none",
			user:             "app_user",
			action:           "SELECT",
			statement:        "SELECT 1",
			reportClass:      "",
			wantActivity:     "",
			wantIsPrivileged: 0,
		},
	}

	db := openPgauditTestDB(t)
	ctx := context.Background()
	for _, tc := range cases {
		legacyPgauditRow(t, db, tc.eventID, "db1", tc.user, tc.action, tc.statement, tc.reportClass)
	}

	updated, err := BackfillPgauditClassification(ctx, db)
	if err != nil {
		t.Fatalf("backfill: %v", err)
	}
	if updated != len(cases) {
		t.Fatalf("updated=%d want=%d", updated, len(cases))
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			activity, priv, version := readClassification(t, db, tc.eventID)
			if activity != tc.wantActivity {
				t.Fatalf("activity_class=%q want=%q", activity, tc.wantActivity)
			}
			if priv != tc.wantIsPrivileged {
				t.Fatalf("is_privileged=%d want=%d", priv, tc.wantIsPrivileged)
			}
			if version != PgauditClassifierVersion {
				t.Fatalf("classifier_version=%d want=%d", version, PgauditClassifierVersion)
			}
		})
	}

	t.Run("is idempotent", func(t *testing.T) {
		again, err := BackfillPgauditClassification(ctx, db)
		if err != nil {
			t.Fatalf("second backfill: %v", err)
		}
		if again != 0 {
			t.Fatalf("second backfill updated=%d want 0", again)
		}
		// No rows added or removed.
		total, err := CountPgauditEvents(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		if total != len(cases) {
			t.Fatalf("total=%d want=%d", total, len(cases))
		}
	})

	t.Run("event ids are unchanged", func(t *testing.T) {
		for _, tc := range cases {
			n, err := CountPgauditEventsByEventID(ctx, db, tc.eventID)
			if err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Fatalf("event_id %s count=%d want 1", tc.eventID, n)
			}
		}
	})
}

// TestCountPgauditEventCategoriesOverlap proves an event can belong to more
// than one category and that Total is not the sum of the categories.
func TestCountPgauditEventCategoriesOverlap(t *testing.T) {
	db := openPgauditTestDB(t)
	ctx := context.Background()

	events := []pgaudit.PgauditEvent{
		{
			EventID: "cat-priv-ddl", Host: "db1", TargetID: "postgres:db1:5432:app",
			User: "postgres", Action: "CREATE TABLE", Statement: "CREATE TABLE t(id int)",
			ActivityClass: pgaudit.ActivityClassSchemaChange, IsPrivileged: true,
			ReportClass: pgaudit.ReportClassSchemaChange,
		},
		{
			EventID: "cat-normal-ddl", Host: "db1", TargetID: "postgres:db1:5432:app",
			User: "app_user", Action: "ALTER TABLE", Statement: "ALTER TABLE t ADD COLUMN n text",
			ActivityClass: pgaudit.ActivityClassSchemaChange, IsPrivileged: false,
			ReportClass: pgaudit.ReportClassSchemaChange,
		},
		{
			EventID: "cat-priv-select", Host: "db1", TargetID: "postgres:db1:5432:app",
			User: "postgres", Action: "SELECT", Statement: "SELECT * FROM t",
			ActivityClass: "", IsPrivileged: true,
			ReportClass: pgaudit.ReportClassPrivileged,
		},
		{
			EventID: "cat-priv-grant", Host: "db1", TargetID: "postgres:db1:5432:app",
			User: "postgres", Action: "GRANT", Statement: "GRANT SELECT ON t TO reader",
			ActivityClass: pgaudit.ActivityClassRoleChange, IsPrivileged: true,
			ReportClass: pgaudit.ReportClassRoleChange,
		},
	}
	if err := PersistPgauditEventsBatchAtomic(ctx, db, events); err != nil {
		t.Fatal(err)
	}

	counts, err := CountPgauditEventCategories(ctx, db, "db1", "", "")
	if err != nil {
		t.Fatal(err)
	}

	want := PgauditCategoryCounts{Total: 4, Privileged: 3, RoleChange: 1, SchemaChange: 2}
	if counts != want {
		t.Fatalf("counts=%+v want=%+v", counts, want)
	}
	// Categories overlap, so summing them must exceed the true total.
	if sum := counts.Privileged + counts.RoleChange + counts.SchemaChange; sum <= counts.Total {
		t.Fatalf("expected overlapping categories to exceed total; sum=%d total=%d", sum, counts.Total)
	}
}

// TestPgauditFilterTranslation proves report_class filters map onto the
// independent columns, so a privileged user's DDL appears under both.
func TestPgauditFilterTranslation(t *testing.T) {
	db := openPgauditTestDB(t)
	ctx := context.Background()

	if err := PersistPgauditEventsBatchAtomic(ctx, db, []pgaudit.PgauditEvent{
		{
			EventID: "flt-priv-ddl", Host: "db1", TargetID: "postgres:db1:5432:app",
			User: "postgres", Action: "CREATE TABLE", Statement: "CREATE TABLE t(id int)",
			ActivityClass: pgaudit.ActivityClassSchemaChange, IsPrivileged: true,
		},
	}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name        string
		reportClass string
		want        int
	}{
		{name: "appears under schema changes", reportClass: pgaudit.ReportClassSchemaChange, want: 1},
		{name: "appears under privileged", reportClass: pgaudit.ReportClassPrivileged, want: 1},
		{name: "not a role change", reportClass: pgaudit.ReportClassRoleChange, want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CountPgauditEventsFiltered(ctx, db, PgauditEventFilter{ReportClass: tc.reportClass})
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("count=%d want=%d", got, tc.want)
			}
		})
	}
}
