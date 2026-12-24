package pgaudit_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

func TestCompactReportEventRoundTripJSON(t *testing.T) {
	ts := time.Date(2026, 9, 1, 6, 0, 0, 0, time.UTC)
	c := pgaudit.CompactReportEvent{
		EventID: "id-1", TargetID: "tgt", Timestamp: ts,
		User: "postgres", Host: "h1", Database: "app",
		Action: "CREATE TABLE", Object: "public.t", Statement: "CREATE TABLE public.t(id int)",
		ActivityClass: pgaudit.ActivityClassSchemaChange, IsPrivileged: true,
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var got pgaudit.CompactReportEvent
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.User != "postgres" || !got.IsPrivileged || got.ActivityClass != pgaudit.ActivityClassSchemaChange {
		t.Fatalf("got=%+v", got)
	}
	ev := got.ToPgauditEvent()
	if ev.SessionID != "" || ev.PostgresMajor != 0 {
		t.Fatalf("lineage/version should be empty: %+v", ev)
	}
	if ev.ReportClass != pgaudit.ReportClassSchemaChange {
		t.Fatalf("report_class=%q", ev.ReportClass)
	}
}
