package analyze_test

import (
	"testing"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
)

func TestIsReportable(t *testing.T) {
	cases := []struct {
		name string
		ev   pgaudit.PgauditEvent
		want bool
	}{
		{name: "irrelevant select", ev: pgaudit.PgauditEvent{Action: "SELECT", Statement: "SELECT 1"}, want: false},
		{name: "privileged", ev: pgaudit.PgauditEvent{IsPrivileged: true, Action: "SELECT"}, want: true},
		{name: "role", ev: pgaudit.PgauditEvent{ActivityClass: pgaudit.ActivityClassRoleChange}, want: true},
		{name: "schema", ev: pgaudit.PgauditEvent{ActivityClass: pgaudit.ActivityClassSchemaChange}, want: true},
		{name: "both", ev: pgaudit.PgauditEvent{ActivityClass: pgaudit.ActivityClassSchemaChange, IsPrivileged: true}, want: true},
		{name: "legacy privileged report_class", ev: pgaudit.PgauditEvent{ReportClass: pgaudit.ReportClassPrivileged}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := analyze.IsReportable(tc.ev); got != tc.want {
				t.Fatalf("IsReportable=%t want %t", got, tc.want)
			}
		})
	}
}
