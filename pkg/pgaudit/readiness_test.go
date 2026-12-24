package pgaudit_test

import (
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

func TestCheckPgAuditInstalled(t *testing.T) {
	if !pgaudit.CheckPgAuditInstalled("pg_stat_statements, pgaudit") {
		t.Fatal("expected pgaudit in shared_preload_libraries to pass")
	}
	if pgaudit.CheckPgAuditInstalled("pg_stat_statements") {
		t.Fatal("expected missing pgaudit to fail")
	}
}

func TestCheckPgAuditLogOK(t *testing.T) {
	if !pgaudit.CheckPgAuditLogOK("role, ddl, write") {
		t.Fatal("expected full pgaudit.log to pass")
	}
	if pgaudit.CheckPgAuditLogOK("ddl, write") {
		t.Fatal("expected missing role to fail")
	}
}

func TestCheckCSVLoggingOK(t *testing.T) {
	if !pgaudit.CheckCSVLoggingOK("csvlog", "on") {
		t.Fatal("expected csvlog+collector on to pass")
	}
	if pgaudit.CheckCSVLoggingOK("stderr", "off") {
		t.Fatal("expected stderr only to fail")
	}
	if !pgaudit.CheckCSVLoggingOK("syslog", "off") {
		t.Fatal("expected syslog destination to pass")
	}
}

func TestEvaluateReadinessUnsupported(t *testing.T) {
	res := pgaudit.EvaluateReadiness(pgaudit.ReadinessInput{PostgresMajor: 13})
	if res.Status != pgaudit.ReadinessUnsupported {
		t.Fatalf("status=%q want unsupported", res.Status)
	}
}

func TestEvaluateReadinessSchemaWithoutActivity(t *testing.T) {
	res := pgaudit.EvaluateReadiness(pgaudit.ReadinessInput{
		PostgresMajor:          18,
		SharedPreloadLibraries: "pgaudit",
		PgAuditLog:             "role, ddl, write",
		LogDestination:         "csvlog",
		LoggingCollector:       "on",
		AnalyzerSchemaOK:       true,
		AnalyzerActivityOK:     false,
	})
	if res.Status != pgaudit.ReadinessNotConfigured {
		t.Fatalf("status=%q want not_configured", res.Status)
	}
	if !res.AnalyzerSchemaOK || res.AnalyzerActivityOK {
		t.Fatal("expected schema ok and activity false")
	}
}

func TestEvaluateReadinessReady(t *testing.T) {
	now := time.Now().UTC()
	res := pgaudit.EvaluateReadiness(pgaudit.ReadinessInput{
		PostgresMajor:          18,
		SharedPreloadLibraries: "pgaudit",
		PgAuditLog:             "role, ddl, write",
		LogDestination:         "csvlog",
		LoggingCollector:       "on",
		AnalyzerSchemaOK:       true,
		AnalyzerActivityOK:     true,
		LastAnalyzerActivity:   &now,
		CollectorSyncOK:        true,
	})
	if res.Status != pgaudit.ReadinessReady {
		t.Fatalf("status=%q want ready", res.Status)
	}
}

func TestEvaluateReadinessProbeError(t *testing.T) {
	res := pgaudit.EvaluateReadiness(pgaudit.ReadinessInput{
		PostgresMajor: 18,
		ProbeError:    "connection refused",
	})
	if res.Status != pgaudit.ReadinessError {
		t.Fatalf("status=%q want error", res.Status)
	}
}
