package daily

import (
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

func TestAggregateIncludesPiiAccessOnlyEvent(t *testing.T) {
	ts := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	compact := pgaudit.ToCompactReportEvent(pgaudit.PgauditEvent{
		EventID:     "pii-1",
		Timestamp:   ts,
		User:        "appuser",
		IsPiiAccess: true,
		PiiColumns:  "users.email",
		Statement:   "SELECT email FROM users",
	})
	deltas := AggregateReportable([]pgaudit.CompactReportEvent{compact})
	if len(deltas.Summaries) != 1 || deltas.Summaries[0].PiiAccessCount != 1 {
		t.Fatalf("summaries=%+v", deltas.Summaries)
	}
	if deltas.Summaries[0].EventCount != 0 {
		t.Fatalf("PII-only must not inflate classic event_count: %+v", deltas.Summaries[0])
	}
}
