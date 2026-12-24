package sync_test

import (
	"strings"
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
)

func TestLatestTimestampFromCSVTailCompleteLine(t *testing.T) {
	t.Parallel()
	tail := []byte(`"2026-09-09 10:18:42.000 UTC","postgres","app",1
"2026-09-09 10:30:15.000 UTC","postgres","app",2
`)
	ts, err := sync.LatestTimestampFromCSVTail(tail)
	if err != nil {
		t.Fatal(err)
	}
	if ts == nil {
		t.Fatal("expected timestamp")
	}
	want := time.Date(2026, 9, 9, 10, 30, 15, 0, time.UTC)
	if !ts.Equal(want) {
		t.Fatalf("got %v want %v", ts, want)
	}
}

func TestLatestTimestampFromCSVTailPartialFinalLine(t *testing.T) {
	t.Parallel()
	// Incomplete final line must not become T_source.
	tail := []byte(`"2026-09-09 10:18:42.000 UTC","postgres","app",1
"2026-09-09 10:30:15.000 UTC","postgres","app",2`)
	ts, err := sync.LatestTimestampFromCSVTail(tail)
	if err != nil {
		t.Fatal(err)
	}
	if ts == nil {
		t.Fatal("expected timestamp from last complete line")
	}
	want := time.Date(2026, 9, 9, 10, 18, 42, 0, time.UTC)
	if !ts.Equal(want) {
		t.Fatalf("got %v want %v (partial line must be ignored)", ts, want)
	}
}

func TestLatestTimestampFromCSVTailEmpty(t *testing.T) {
	t.Parallel()
	ts, err := sync.LatestTimestampFromCSVTail(nil)
	if err != nil || ts != nil {
		t.Fatalf("got ts=%v err=%v", ts, err)
	}
	ts, err = sync.LatestTimestampFromCSVTail([]byte(""))
	if err != nil || ts != nil {
		t.Fatalf("got ts=%v err=%v", ts, err)
	}
}

func TestLatestTimestampFromCSVTailMalformedRows(t *testing.T) {
	t.Parallel()
	tail := []byte(`not-a-csv-row
"bad-time","x"
"2026-09-09 11:00:00.000 UTC","postgres","db",9
`)
	ts, err := sync.LatestTimestampFromCSVTail(tail)
	if err != nil {
		t.Fatal(err)
	}
	if ts == nil {
		t.Fatal("expected timestamp after skipping malformed rows")
	}
	want := time.Date(2026, 9, 9, 11, 0, 0, 0, time.UTC)
	if !ts.Equal(want) {
		t.Fatalf("got %v want %v", ts, want)
	}
}

func TestLatestTimestampFromCSVTailOnlyPartial(t *testing.T) {
	t.Parallel()
	tail := []byte(`"2026-09-09 10:30:15.000 UTC","postgres"`) // no newline
	ts, err := sync.LatestTimestampFromCSVTail(tail)
	if err != nil {
		t.Fatal(err)
	}
	if ts != nil {
		t.Fatalf("partial-only buffer must not yield T_source, got %v", ts)
	}
}

func TestLatestTimestampFromCSVTailRotationNewerFileContent(t *testing.T) {
	t.Parallel()
	// Simulates reading the newest rotated file's tail (caller picks file);
	// parser must still take the last complete line.
	older := `"2026-09-08 23:59:59.000 UTC","postgres","db",1` + "\n"
	newer := `"2026-09-09 00:00:01.000 UTC","postgres","db",2` + "\n"
	ts, err := sync.LatestTimestampFromCSVTail([]byte(older + newer))
	if err != nil {
		t.Fatal(err)
	}
	if ts == nil || !ts.Equal(time.Date(2026, 9, 9, 0, 0, 1, 0, time.UTC)) {
		t.Fatalf("got %v", ts)
	}
}

func TestLatestTimestampFromCSVTailGrowingFileUsesCompleteOnly(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	b.WriteString(`"2026-09-09 09:00:00.000 UTC","u","d",1` + "\n")
	b.WriteString(`"2026-09-09 09:05:00.000 UTC","u","d",2` + "\n")
	b.WriteString(`"2026-09-09 09:10:00.000 UTC","u","d",3`) // in-flight write
	ts, err := sync.LatestTimestampFromCSVTail([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 9, 9, 9, 5, 0, 0, time.UTC)
	if ts == nil || !ts.Equal(want) {
		t.Fatalf("got %v want %v", ts, want)
	}
}
