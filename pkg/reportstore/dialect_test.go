package reportstore

import (
	"database/sql"
	"testing"

	_ "github.com/lib/pq"
	_ "modernc.org/sqlite"
)

func TestRebindDollar(t *testing.T) {
	in := `SELECT * FROM pgaudit_events WHERE host = ? AND action != '?' AND user_name = ? LIMIT ?`
	want := `SELECT * FROM pgaudit_events WHERE host = $1 AND action != '?' AND user_name = $2 LIMIT $3`
	if got := rebindDollar(in); got != want {
		t.Fatalf("rebindDollar mismatch:\ngot:  %s\nwant: %s", got, want)
	}
}

func TestIsPostgresDB(t *testing.T) {
	pgDB, err := sql.Open("postgres", "postgres://user:pass@localhost:5432/db?sslmode=disable")
	if err != nil {
		t.Fatalf("open postgres driver: %v", err)
	}
	defer pgDB.Close()
	if !isPostgresDB(pgDB) {
		t.Fatalf("expected isPostgresDB=true for lib/pq driver")
	}

	sqDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite driver: %v", err)
	}
	defer sqDB.Close()
	if isPostgresDB(sqDB) {
		t.Fatalf("expected isPostgresDB=false for sqlite driver")
	}
}
