package sync_test

import (
	"testing"

	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
)

func TestParseDatabaseFromMessage(t *testing.T) {
	got := sync.ParseDatabaseFromMessage("%m [%p]: db=appdb,user=alice,app=psql,client=127.0.0.1")
	if got != "appdb" {
		t.Fatalf("got %q want appdb", got)
	}
}

func TestParseDatabaseFromMessageEmpty(t *testing.T) {
	if sync.ParseDatabaseFromMessage("") != "" {
		t.Fatal("expected empty")
	}
	if sync.ParseDatabaseFromMessage("no database here") != "" {
		t.Fatal("expected empty")
	}
}
