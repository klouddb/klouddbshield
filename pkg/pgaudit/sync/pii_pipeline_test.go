package sync_test

import (
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/pii"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
)

func TestPiiAccessCollectorPipeline(t *testing.T) {
	ts := time.Date(2026, 10, 31, 6, 30, 0, 0, time.UTC)
	raw := []pgaudit.PgauditEvent{
		{
			EventID: "plain-sel", Timestamp: ts, LogTime: ts,
			User: "app", Host: "vps-host", Action: "SELECT", Statement: `SELECT 1`,
		},
		{
			EventID: "pii-sel", Timestamp: ts, LogTime: ts,
			User: "app", Host: "vps-host", Action: "SELECT",
			Statement: `SELECT email, name FROM public.users`,
		},
	}
	inv := pii.Inventory{Columns: []pii.Column{{Table: "public.users", Column: "email"}}}
	for i := range raw {
		analyze.ApplyPiiAccess(&raw[i], inv)
	}

	classic := sync.FilterReportableCompacts(raw)
	if len(classic) != 0 {
		t.Fatalf("classic reportable=%d want 0", len(classic))
	}

	stored := sync.FilterStoredCompacts(raw)
	if len(stored) != 1 {
		t.Fatalf("stored=%d want 1 (PII row only)", len(stored))
	}
	if stored[0].EventID != "pii-sel" || !stored[0].IsPiiAccess {
		t.Fatalf("stored=%+v", stored[0])
	}
	if stored[0].ToPgauditEvent().ReportClass != pgaudit.ReportClassPiiAccess {
		t.Fatalf("report_class=%q", stored[0].ToPgauditEvent().ReportClass)
	}
	if stored[0].PiiColumns == "" {
		t.Fatalf("missing pii_columns on compact: %+v", stored[0])
	}

	rollups := pgauditdaily.IngestFromDeltas(pgauditdaily.AggregateReportable(stored))
	if len(rollups.Summaries) != 1 {
		t.Fatalf("summaries=%+v", rollups.Summaries)
	}
	s := rollups.Summaries[0]
	if s.PiiAccessCount != 1 || s.EventCount != 0 {
		t.Fatalf("summary=%+v", s)
	}
	foundSelect := false
	for _, a := range rollups.Actions {
		if a.ReportClass == pgaudit.ReportClassPiiAccess && a.Action == "SELECT" && a.Count == 1 {
			foundSelect = true
		}
	}
	if !foundSelect {
		t.Fatalf("actions=%+v", rollups.Actions)
	}
}
