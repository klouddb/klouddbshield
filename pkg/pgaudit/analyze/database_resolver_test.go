package analyze_test

import (
	"testing"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
)

func TestResolveDatabaseLogSourcePriority(t *testing.T) {
	res := analyze.ResolveDatabase(analyze.DatabaseResolverInput{
		LogSourceDatabase:  "app_db",
		ConfiguredDatabase: "pgaudit_test",
	})
	if res.Database != "app_db" || res.DatabaseUnavailable {
		t.Fatalf("got %+v want app_db available", res)
	}
}

func TestResolveDatabaseConfiguredFallback(t *testing.T) {
	res := analyze.ResolveDatabase(analyze.DatabaseResolverInput{
		ConfiguredDatabase: "pgaudit_test",
	})
	if res.Database != "pgaudit_test" || res.DatabaseUnavailable {
		t.Fatalf("got %+v want configured db", res)
	}
}

func TestResolveDatabaseUnavailable(t *testing.T) {
	res := analyze.ResolveDatabase(analyze.DatabaseResolverInput{})
	if res.Database != "" || !res.DatabaseUnavailable {
		t.Fatalf("got %+v want empty unavailable", res)
	}
}

func TestApplyDatabaseResolution(t *testing.T) {
	event := &pgaudit.PgauditEvent{}
	analyze.ApplyDatabaseResolution(event, analyze.DatabaseResolution{
		Database:            "sales",
		DatabaseUnavailable: false,
	})
	if event.Database != "sales" || event.DatabaseUnavailable {
		t.Fatalf("event=%+v", event)
	}
}

func TestResolveDatabaseNeverUsesCurrentDatabase(t *testing.T) {
	// Explicit contract: empty inputs must not fabricate a database name.
	res := analyze.ResolveDatabase(analyze.DatabaseResolverInput{
		LogSourceDatabase:  "",
		ConfiguredDatabase: "",
	})
	if res.Database == "current_database()" || res.Database != "" {
		t.Fatalf("must not fabricate database, got %+v", res)
	}
}
