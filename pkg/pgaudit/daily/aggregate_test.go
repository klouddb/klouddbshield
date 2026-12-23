package daily

import (
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

func TestSummaryDateIST(t *testing.T) {
	tests := []struct {
		name string
		utc  time.Time
		want string
	}{
		{
			name: "before IST midnight stays previous day",
			utc:  time.Date(2026, 10, 30, 18, 29, 0, 0, time.UTC),
			want: "2026-10-30",
		},
		{
			name: "IST midnight is 18:30 UTC previous calendar day",
			utc:  time.Date(2026, 10, 30, 18, 30, 0, 0, time.UTC),
			want: "2026-10-31",
		},
		{
			name: "late UTC evening is next IST morning",
			utc:  time.Date(2026, 10, 30, 20, 0, 0, 0, time.UTC),
			want: "2026-10-31",
		},
		{
			name: "zero time",
			utc:  time.Time{},
			want: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := SummaryDateIST(tc.utc); got != tc.want {
				t.Fatalf("SummaryDateIST() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseISTDateRange(t *testing.T) {
	tests := []struct {
		name     string
		from, to string
		wantDays int
		wantErr  bool
	}{
		{name: "ten inclusive days", from: "2026-10-22", to: "2026-10-31", wantDays: 10},
		{name: "single day", from: "2026-10-31", to: "2026-10-31", wantDays: 1},
		{name: "reversed", from: "2026-10-31", to: "2026-10-22", wantErr: true},
		{name: "empty from", from: "", to: "2026-10-31", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, fromDate, toDate, err := ParseISTDateRange(tc.from, tc.to)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			days, err := IterateISTDates(fromDate, toDate)
			if err != nil {
				t.Fatal(err)
			}
			if len(days) != tc.wantDays {
				t.Fatalf("days=%d want %d (%v)", len(days), tc.wantDays, days)
			}
		})
	}
}

func TestAggregateReportable(t *testing.T) {
	istMidnight := time.Date(2026, 10, 30, 18, 30, 0, 0, time.UTC) // 2026-10-31 IST
	sameDay := time.Date(2026, 10, 31, 8, 0, 0, 0, time.UTC)       // still 2026-10-31 IST

	tests := []struct {
		name          string
		events        []pgaudit.CompactReportEvent
		wantDate      string
		wantPriv      int
		wantRole      int
		wantSchema    int
		wantEvent     int
		wantRoleGrant int
		wantUsers     int
	}{
		{
			name: "privileged select",
			events: []pgaudit.CompactReportEvent{{
				Timestamp:    istMidnight,
				User:         "postgres",
				Action:       "SELECT",
				Statement:    "SELECT 1",
				IsPrivileged: true,
			}},
			wantDate:  "2026-10-31",
			wantPriv:  1,
			wantEvent: 1,
			wantUsers: 1,
		},
		{
			name: "role grant and schema create",
			events: []pgaudit.CompactReportEvent{
				{
					Timestamp:     sameDay,
					User:          "admin",
					Action:        "GRANT",
					Statement:     "GRANT SELECT ON t TO u",
					ActivityClass: pgaudit.ActivityClassRoleChange,
				},
				{
					Timestamp:     sameDay,
					User:          "admin",
					Action:        "CREATE TABLE",
					Statement:     "CREATE TABLE t(id int)",
					ActivityClass: pgaudit.ActivityClassSchemaChange,
				},
			},
			wantDate:      "2026-10-31",
			wantRole:      1,
			wantSchema:    1,
			wantEvent:     2,
			wantRoleGrant: 1,
			wantUsers:     2, // admin on role + admin on schema
		},
		{
			name: "superuser ddl counts privileged and schema",
			events: []pgaudit.CompactReportEvent{{
				Timestamp:     sameDay,
				User:          "postgres",
				Action:        "ALTER TABLE",
				Statement:     "ALTER TABLE t ADD c int",
				ActivityClass: pgaudit.ActivityClassSchemaChange,
				IsPrivileged:  true,
			}},
			wantDate:   "2026-10-31",
			wantPriv:   1,
			wantSchema: 1,
			wantEvent:  1,
			wantUsers:  2,
		},
		{
			name:   "empty",
			events: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := AggregateReportable(tc.events)
			if tc.wantEvent == 0 {
				if len(got.Summaries) != 0 {
					t.Fatalf("summaries=%d want 0", len(got.Summaries))
				}
				return
			}
			if len(got.Summaries) != 1 {
				t.Fatalf("summaries=%d want 1", len(got.Summaries))
			}
			s := got.Summaries[0]
			if s.SummaryDate != tc.wantDate || s.EventCount != tc.wantEvent ||
				s.PrivilegedCount != tc.wantPriv || s.RoleChangeCount != tc.wantRole ||
				s.SchemaChangeCount != tc.wantSchema {
				t.Fatalf("summary=%+v", s)
			}
			if tc.wantRoleGrant > 0 {
				found := false
				for _, a := range got.Actions {
					if a.ReportClass == pgaudit.ReportClassRoleChange && a.Action == "GRANT" && a.Count == tc.wantRoleGrant {
						found = true
					}
				}
				if !found {
					t.Fatalf("missing GRANT action count: %+v", got.Actions)
				}
			}
			if len(got.Users) != tc.wantUsers {
				t.Fatalf("users=%d want %d (%+v)", len(got.Users), tc.wantUsers, got.Users)
			}
		})
	}
}

func TestNormalizeReportActions(t *testing.T) {
	tests := []struct {
		name      string
		action    string
		statement string
		wantRole  string
		wantDDL   string
	}{
		{name: "grant", action: "GRANT", statement: "GRANT SELECT ON t TO u", wantRole: "GRANT"},
		{name: "create user as role", action: "CREATE USER", statement: "CREATE USER app", wantRole: "CREATE ROLE"},
		{name: "alter table", action: "ALTER TABLE", statement: "ALTER TABLE t ADD c int", wantDDL: "ALTER TABLE"},
		{name: "create index", action: "CREATE INDEX", statement: "CREATE INDEX i ON t(id)", wantDDL: "CREATE INDEX"},
		{name: "select is neither", action: "SELECT", statement: "SELECT 1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := NormalizeRoleAction(tc.action, tc.statement); got != tc.wantRole {
				t.Fatalf("role=%q want %q", got, tc.wantRole)
			}
			if got := NormalizeSchemaAction(tc.action, tc.statement); got != tc.wantDDL {
				t.Fatalf("schema=%q want %q", got, tc.wantDDL)
			}
		})
	}
}

func TestCapUsers(t *testing.T) {
	tests := []struct {
		name    string
		nUsers  int
		maxKeep int
		wantLen int
		minKept int
	}{
		{name: "caps to max", nUsers: 25, maxKeep: 20, wantLen: 20, minKept: 6},
		{name: "under cap keeps all", nUsers: 5, maxKeep: 20, wantLen: 5, minKept: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			users := map[dimKey]int{}
			for i := 0; i < tc.nUsers; i++ {
				users[dimKey{
					date:  "2026-10-31",
					class: pgaudit.ReportClassPrivileged,
					name:  string(rune('a'+i%26)) + string(rune('0'+i/26)),
				}] = i + 1
			}
			got := capUsers(users, tc.maxKeep)
			if len(got) != tc.wantLen {
				t.Fatalf("capped=%d want %d", len(got), tc.wantLen)
			}
			for _, u := range got {
				if u.Count < tc.minKept {
					t.Fatalf("kept user %s count=%d below floor %d", u.UserName, u.Count, tc.minKept)
				}
			}
		})
	}
}
