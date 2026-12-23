package pgaudit_test

import (
	"testing"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

func TestAnalyzerLagSeconds(t *testing.T) {
	t.Parallel()

	must := func(v *int64) int64 {
		t.Helper()
		if v == nil {
			t.Fatal("expected non-nil lag")
		}
		return *v
	}

	t.Run("normal lag", func(t *testing.T) {
		got := must(pgaudit.AnalyzerLagSeconds(
			"2026-09-09T10:30:15Z",
			"2026-09-09T10:18:42Z",
		))
		if got != 693 {
			t.Fatalf("lag=%d want 693", got)
		}
	})

	t.Run("zero lag", func(t *testing.T) {
		got := must(pgaudit.AnalyzerLagSeconds(
			"2026-09-09T10:30:15Z",
			"2026-09-09T10:30:15Z",
		))
		if got != 0 {
			t.Fatalf("lag=%d want 0", got)
		}
	})

	t.Run("analyzer behind", func(t *testing.T) {
		got := must(pgaudit.AnalyzerLagSeconds(
			"2026-09-09T12:00:00Z",
			"2026-09-09T10:00:00Z",
		))
		if got != 7200 {
			t.Fatalf("lag=%d want 7200", got)
		}
	})

	t.Run("missing source", func(t *testing.T) {
		if pgaudit.AnalyzerLagSeconds("", "2026-09-09T10:00:00Z") != nil {
			t.Fatal("expected nil lag when source missing")
		}
	})

	t.Run("missing processed", func(t *testing.T) {
		if pgaudit.AnalyzerLagSeconds("2026-09-09T10:00:00Z", "") != nil {
			t.Fatal("expected nil lag when processed missing")
		}
	})

	t.Run("negative clamped to zero", func(t *testing.T) {
		got := must(pgaudit.AnalyzerLagSeconds(
			"2026-09-09T10:00:00Z",
			"2026-09-09T11:00:00Z",
		))
		if got != 0 {
			t.Fatalf("lag=%d want 0", got)
		}
	})
}
