package pgaudit_test

import (
	"testing"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

func TestApprovalStatusConstants(t *testing.T) {
	if pgaudit.ApprovalStatusApproved != "approved" {
		t.Fatal("unexpected approved constant")
	}
	if pgaudit.ApprovalStatusPending != "pending" {
		t.Fatal("unexpected pending constant")
	}
	if pgaudit.ApprovalStatusNotRequired != "not_required" {
		t.Fatal("unexpected not_required constant")
	}
}

func TestReportClassConstants(t *testing.T) {
	if pgaudit.ReportClassPrivileged != "privileged" {
		t.Fatal("unexpected privileged report class")
	}
	if pgaudit.ReportClassRoleChange != "role_change" {
		t.Fatal("unexpected role_change report class")
	}
	if pgaudit.ReportClassSchemaChange != "schema_change" {
		t.Fatal("unexpected schema_change report class")
	}
}

func TestBestEffortTelemetryNote(t *testing.T) {
	if pgaudit.BestEffortTelemetryNote == "" {
		t.Fatal("expected best-effort telemetry note")
	}
}

func TestCollectionHealthFields(t *testing.T) {
	h := pgaudit.CollectionHealth{ReadinessStatus: pgaudit.ReadinessNotConfigured}
	if h.ReadinessStatus != pgaudit.ReadinessNotConfigured {
		t.Fatalf("readiness=%q", h.ReadinessStatus)
	}
}
