package sync_test

import (
	"testing"

	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
)

func TestGenerateEventIDStable(t *testing.T) {
	id1 := sync.GenerateEventID("postgres:host:5432:db", "sess", 5, 1, 0)
	id2 := sync.GenerateEventID("postgres:host:5432:db", "sess", 5, 1, 0)
	if id1 != id2 {
		t.Fatalf("ids differ: %q vs %q", id1, id2)
	}
	if id1 == "" {
		t.Fatal("expected non-empty event_id")
	}
}

func TestGenerateEventIDDistinctSubstatement(t *testing.T) {
	a := sync.GenerateEventID("t", "s", 1, 1, 0)
	b := sync.GenerateEventID("t", "s", 1, 1, 1)
	if a == b {
		t.Fatal("expected different event_id for different substatement")
	}
}
