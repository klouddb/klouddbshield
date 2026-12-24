package analyze_test

import (
	"testing"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
)

func TestIsPrivileged(t *testing.T) {
	cases := []struct {
		name string
		user string
		ctx  analyze.PrivilegedContext
		want bool
	}{
		{
			name: "superuser by rolsuper",
			user: "postgres",
			ctx:  analyze.PrivilegedContext{SuperuserUsers: analyze.BuildSuperuserSet([]string{"postgres"})},
			want: true,
		},
		{
			name: "non privileged user",
			user: "app_user",
			ctx:  analyze.PrivilegedContext{SuperuserUsers: analyze.BuildSuperuserSet([]string{"postgres"})},
			want: false,
		},
		{
			name: "configured privileged user",
			user: "dba_admin",
			ctx:  analyze.PrivilegedContext{ConfiguredUsers: []string{"dba_admin"}},
			want: true,
		},
		{
			name: "configured role membership",
			user: "shield_admin",
			ctx: analyze.PrivilegedContext{
				ConfiguredRoles:    []string{"audit_admins"},
				UserRoleMembership: map[string][]string{"shield_admin": {"audit_admins", "readers"}},
			},
			want: true,
		},
		{
			name: "empty user",
			user: "",
			ctx:  analyze.PrivilegedContext{SuperuserUsers: analyze.BuildSuperuserSet([]string{"postgres"})},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := analyze.IsPrivileged(tc.user, tc.ctx); got != tc.want {
				t.Fatalf("privileged=%t want=%t", got, tc.want)
			}
		})
	}
}

// TestClassifyReportByCommand covers the activity-first precedence: the command
// decides the class, so a superuser's DDL is still a schema change.
func TestClassifyReportByCommand(t *testing.T) {
	superuser := analyze.PrivilegedContext{
		SuperuserUsers: analyze.BuildSuperuserSet([]string{"postgres"}),
	}

	cases := []struct {
		name      string
		user      string
		action    string
		statement string
		ctx       analyze.PrivilegedContext
		want      string
	}{
		{
			name:      "create table by superuser",
			user:      "postgres",
			action:    "CREATE TABLE",
			statement: "CREATE TABLE public.users(id int)",
			ctx:       superuser,
			want:      analyze.ReportClassSchemaChange,
		},
		{
			name:      "alter table by superuser",
			user:      "postgres",
			action:    "ALTER TABLE",
			statement: "ALTER TABLE public.users ADD COLUMN note text",
			ctx:       superuser,
			want:      analyze.ReportClassSchemaChange,
		},
		{
			name:      "create index by superuser",
			user:      "postgres",
			action:    "CREATE INDEX",
			statement: "CREATE INDEX idx_users_id ON public.users(id)",
			ctx:       superuser,
			want:      analyze.ReportClassSchemaChange,
		},
		{
			name:      "drop table by superuser",
			user:      "postgres",
			action:    "DROP TABLE",
			statement: "DROP TABLE public.users",
			ctx:       superuser,
			want:      analyze.ReportClassSchemaChange,
		},
		{
			name:      "create schema by superuser",
			user:      "postgres",
			action:    "CREATE SCHEMA",
			statement: "CREATE SCHEMA reporting",
			ctx:       superuser,
			want:      analyze.ReportClassSchemaChange,
		},
		{
			name:      "create view by superuser",
			user:      "postgres",
			action:    "CREATE VIEW",
			statement: "CREATE VIEW v_users AS SELECT id FROM public.users",
			ctx:       superuser,
			want:      analyze.ReportClassSchemaChange,
		},
		{
			name:      "create table by non privileged user",
			user:      "app_user",
			action:    "CREATE TABLE",
			statement: "CREATE TABLE app.orders(id int)",
			ctx:       superuser,
			want:      analyze.ReportClassSchemaChange,
		},
		{
			name:      "grant by superuser is role change",
			user:      "postgres",
			action:    "GRANT",
			statement: "GRANT SELECT ON public.users TO reader",
			ctx:       superuser,
			want:      analyze.ReportClassRoleChange,
		},
		{
			name:      "revoke by non privileged user",
			user:      "app_user",
			action:    "REVOKE",
			statement: "REVOKE SELECT ON public.users FROM reader",
			ctx:       superuser,
			want:      analyze.ReportClassRoleChange,
		},
		{
			name:      "select by superuser falls back to privileged",
			user:      "postgres",
			action:    "SELECT",
			statement: "SELECT * FROM public.users",
			ctx:       superuser,
			want:      analyze.ReportClassPrivileged,
		},
		{
			name:      "select by non privileged user is unclassified",
			user:      "app_user",
			action:    "SELECT",
			statement: "SELECT * FROM public.users",
			ctx:       superuser,
			want:      "",
		},
		{
			name:      "ddl mentioning grant is not stolen by role change",
			user:      "app_user",
			action:    "CREATE TABLE",
			statement: "CREATE TABLE audit.grant_log(id int, note text default 'GRANT')",
			ctx:       superuser,
			want:      analyze.ReportClassSchemaChange,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := pgaudit.PgauditEvent{
				User:      tc.user,
				Action:    tc.action,
				Statement: tc.statement,
			}
			if got := analyze.ClassifyReport(event, tc.ctx); got != tc.want {
				t.Fatalf("class=%q want=%q", got, tc.want)
			}
		})
	}
}

func TestIsSchemaChangeCommands(t *testing.T) {
	cases := []struct {
		name   string
		action string
		want   bool
	}{
		{name: "create table", action: "CREATE TABLE", want: true},
		{name: "alter table", action: "ALTER TABLE", want: true},
		{name: "drop table", action: "DROP TABLE", want: true},
		{name: "create index", action: "CREATE INDEX", want: true},
		{name: "alter index", action: "ALTER INDEX", want: true},
		{name: "drop index", action: "DROP INDEX", want: true},
		{name: "create schema", action: "CREATE SCHEMA", want: true},
		{name: "drop schema", action: "DROP SCHEMA", want: true},
		{name: "create view", action: "CREATE VIEW", want: true},
		{name: "drop view", action: "DROP VIEW", want: true},
		{name: "create materialized view", action: "CREATE MATERIALIZED VIEW", want: true},
		{name: "create sequence", action: "CREATE SEQUENCE", want: true},
		{name: "drop sequence", action: "DROP SEQUENCE", want: true},
		{name: "lowercase from analyzer", action: "create table", want: true},
		{name: "extra whitespace", action: "  create   materialized   view ", want: true},
		{name: "grant is not schema", action: "GRANT", want: false},
		{name: "select is not schema", action: "SELECT", want: false},
		{name: "empty action", action: "", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := pgaudit.PgauditEvent{Action: tc.action}
			if got := analyze.IsSchemaChange(event); got != tc.want {
				t.Fatalf("schema_change=%t want=%t", got, tc.want)
			}
		})
	}
}

func TestIsRoleChangeCommands(t *testing.T) {
	cases := []struct {
		name   string
		action string
		want   bool
	}{
		{name: "grant", action: "GRANT", want: true},
		{name: "revoke", action: "REVOKE", want: true},
		{name: "create role", action: "CREATE ROLE", want: true},
		{name: "alter role", action: "ALTER ROLE", want: true},
		{name: "drop role", action: "DROP ROLE", want: true},
		{name: "create user", action: "CREATE USER", want: true},
		{name: "create table is not role", action: "CREATE TABLE", want: false},
		{name: "empty action", action: "", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := pgaudit.PgauditEvent{Action: tc.action}
			if got := analyze.IsRoleChange(event); got != tc.want {
				t.Fatalf("role_change=%t want=%t", got, tc.want)
			}
		})
	}
}

// TestClassifyFromStatementFallback covers events where the analyzer supplied no
// command and only the statement text is available.
func TestClassifyFromStatementFallback(t *testing.T) {
	cases := []struct {
		name      string
		statement string
		want      string
	}{
		{
			name:      "drop index concurrently",
			statement: "DROP INDEX CONCURRENTLY idx_users_email",
			want:      analyze.ReportClassSchemaChange,
		},
		{
			name:      "create materialized view",
			statement: "CREATE MATERIALIZED VIEW mv_sales AS SELECT 1",
			want:      analyze.ReportClassSchemaChange,
		},
		{
			name:      "alter role",
			statement: "ALTER ROLE app SET search_path = public",
			want:      analyze.ReportClassRoleChange,
		},
		{
			name:      "revoke all",
			statement: "REVOKE ALL ON SCHEMA public FROM PUBLIC",
			want:      analyze.ReportClassRoleChange,
		},
		{
			name:      "trailing grant does not classify",
			statement: "SELECT 'GRANT' FROM public.users",
			want:      "",
		},
		{
			name:      "plain select",
			statement: "SELECT * FROM public.users",
			want:      "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			event := pgaudit.PgauditEvent{Statement: tc.statement}
			if got := analyze.ClassifyReport(event, analyze.PrivilegedContext{}); got != tc.want {
				t.Fatalf("class=%q want=%q", got, tc.want)
			}
		})
	}
}

// TestClassifyAndApplyIndependentFields proves ActivityClass and IsPrivileged
// are orthogonal: a superuser's CREATE TABLE is both.
func TestClassifyAndApplyIndependentFields(t *testing.T) {
	superuser := analyze.PrivilegedContext{
		SuperuserUsers: analyze.BuildSuperuserSet([]string{"postgres"}),
	}
	cases := []struct {
		name         string
		user         string
		action       string
		statement    string
		wantActivity string
		wantPriv     bool
	}{
		{
			name: "create table by postgres is privileged and schema change",
			user: "postgres", action: "CREATE TABLE", statement: "CREATE TABLE t(id int)",
			wantActivity: analyze.ReportClassSchemaChange, wantPriv: true,
		},
		{
			name: "create table by normal user is schema change only",
			user: "app_user", action: "CREATE TABLE", statement: "CREATE TABLE t(id int)",
			wantActivity: analyze.ReportClassSchemaChange, wantPriv: false,
		},
		{
			name: "select by postgres is privileged only",
			user: "postgres", action: "SELECT", statement: "SELECT * FROM t",
			wantActivity: "", wantPriv: true,
		},
		{
			name: "grant by postgres is privileged and role change",
			user: "postgres", action: "GRANT", statement: "GRANT SELECT ON t TO reader",
			wantActivity: analyze.ReportClassRoleChange, wantPriv: true,
		},
		{
			name: "revoke by normal user is role change only",
			user: "app_user", action: "REVOKE", statement: "REVOKE SELECT ON t FROM reader",
			wantActivity: analyze.ReportClassRoleChange, wantPriv: false,
		},
		{
			name: "select by normal user is neither",
			user: "app_user", action: "SELECT", statement: "SELECT * FROM t",
			wantActivity: "", wantPriv: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := &pgaudit.PgauditEvent{User: tc.user, Action: tc.action, Statement: tc.statement}
			analyze.ClassifyAndApply(ev, superuser)
			if ev.ActivityClass != tc.wantActivity {
				t.Fatalf("activity_class=%q want=%q", ev.ActivityClass, tc.wantActivity)
			}
			if ev.IsPrivileged != tc.wantPriv {
				t.Fatalf("is_privileged=%t want=%t", ev.IsPrivileged, tc.wantPriv)
			}
		})
	}
}

// TestDeriveStoredClassification covers the three producers the persistence
// layer must tolerate: current collector, legacy collector, and stored rows.
func TestDeriveStoredClassification(t *testing.T) {
	cases := []struct {
		name         string
		event        pgaudit.PgauditEvent
		wantActivity string
		wantPriv     bool
	}{
		{
			name: "current collector values are used as is",
			event: pgaudit.PgauditEvent{
				ActivityClass: analyze.ReportClassSchemaChange,
				IsPrivileged:  true,
				Action:        "CREATE TABLE",
			},
			wantActivity: analyze.ReportClassSchemaChange,
			wantPriv:     true,
		},
		{
			name: "legacy privileged ddl recomputes activity and keeps privileged",
			event: pgaudit.PgauditEvent{
				ReportClass: analyze.ReportClassPrivileged,
				Action:      "CREATE TABLE",
				Statement:   "CREATE TABLE t(id int)",
			},
			wantActivity: analyze.ReportClassSchemaChange,
			wantPriv:     true,
		},
		{
			name: "legacy privileged select has no activity",
			event: pgaudit.PgauditEvent{
				ReportClass: analyze.ReportClassPrivileged,
				Action:      "SELECT",
				Statement:   "SELECT 1",
			},
			wantActivity: "",
			wantPriv:     true,
		},
		{
			name: "legacy schema change is preserved and not privileged",
			event: pgaudit.PgauditEvent{
				ReportClass: analyze.ReportClassSchemaChange,
				Action:      "DDL",
				Statement:   "CREATE TABLE t(id int)",
			},
			wantActivity: analyze.ReportClassSchemaChange,
			wantPriv:     false,
		},
		{
			name: "legacy role change label wins over statement text",
			event: pgaudit.PgauditEvent{
				ReportClass: analyze.ReportClassRoleChange,
				Action:      "DDL",
				Statement:   "CREATE TABLE t(id int)",
			},
			wantActivity: analyze.ReportClassRoleChange,
			wantPriv:     false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			activity, priv := analyze.DeriveStoredClassification(tc.event)
			if activity != tc.wantActivity {
				t.Fatalf("activity_class=%q want=%q", activity, tc.wantActivity)
			}
			if priv != tc.wantPriv {
				t.Fatalf("is_privileged=%t want=%t", priv, tc.wantPriv)
			}
		})
	}
}

func TestClassifyAndApply(t *testing.T) {
	cases := []struct {
		name  string
		event *pgaudit.PgauditEvent
		want  string
	}{
		{
			name:  "nil event is ignored",
			event: nil,
		},
		{
			name:  "sets schema change",
			event: &pgaudit.PgauditEvent{Action: "CREATE TABLE"},
			want:  analyze.ReportClassSchemaChange,
		},
		{
			name:  "sets role change",
			event: &pgaudit.PgauditEvent{Statement: "ALTER ROLE app SET search_path = public"},
			want:  analyze.ReportClassRoleChange,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			analyze.ClassifyAndApply(tc.event, analyze.PrivilegedContext{})
			if tc.event == nil {
				return
			}
			if tc.event.ReportClass != tc.want {
				t.Fatalf("report_class=%q want=%q", tc.event.ReportClass, tc.want)
			}
		})
	}
}
