package sync_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
)

var drainBaseTime = time.Date(2026, 9, 1, 6, 0, 0, 0, time.UTC)

// buildDrainEvents makes n sequential events starting at the given offset so
// each batch is strictly after the previous composite cursor.
func buildDrainEvents(offset, n int) []pgaudit.PgauditEvent {
	out := make([]pgaudit.PgauditEvent, 0, n)
	for i := 0; i < n; i++ {
		seq := offset + i
		out = append(out, pgaudit.PgauditEvent{
			EventID:        fmt.Sprintf("ev-%d", seq),
			LogTime:        drainBaseTime.Add(time.Duration(seq) * time.Second),
			Timestamp:      drainBaseTime.Add(time.Duration(seq) * time.Second),
			SessionID:      "sess-1",
			SessionLineNum: int64(seq),
		})
	}
	return out
}

// fakeAnalyzer serves fixed-size batches until its total is exhausted.
type fakeAnalyzer struct {
	total     int
	served    int
	fetchCall int
	pushed    []sync.DrainBatch
	cursors   []sync.CompositeCursor
	pushErr   error
	pushAfter int
}

func (f *fakeAnalyzer) fetch(_ context.Context, _ sync.CompositeCursor, limit int) (sync.DrainBatch, error) {
	f.fetchCall++
	remaining := f.total - f.served
	if remaining <= 0 {
		return sync.DrainBatch{}, nil
	}
	n := limit
	if remaining < n {
		n = remaining
	}
	events := buildDrainEvents(f.served, n)
	f.served += n
	return sync.DrainBatch{Events: events, RowCount: n}, nil
}

func (f *fakeAnalyzer) push(_ context.Context, batch sync.DrainBatch, next sync.CompositeCursor) error {
	if f.pushErr != nil && len(f.pushed) >= f.pushAfter {
		return f.pushErr
	}
	f.pushed = append(f.pushed, batch)
	f.cursors = append(f.cursors, next)
	return nil
}

func TestDrainBatches(t *testing.T) {
	cases := []struct {
		name         string
		total        int
		batchSize    int
		maxBatches   int
		wantBatches  int
		wantEvents   int
		wantCaughtUp bool
		wantStop     string
	}{
		{
			name:         "empty analyzer does not advance",
			total:        0,
			batchSize:    5,
			maxBatches:   10,
			wantBatches:  0,
			wantEvents:   0,
			wantCaughtUp: true,
			wantStop:     sync.DrainStopCaughtUp,
		},
		{
			name:         "single partial batch",
			total:        3,
			batchSize:    5,
			maxBatches:   10,
			wantBatches:  1,
			wantEvents:   3,
			wantCaughtUp: true,
			wantStop:     sync.DrainStopCaughtUp,
		},
		{
			name:         "drains multiple batches in one run",
			total:        12,
			batchSize:    5,
			maxBatches:   10,
			wantBatches:  3,
			wantEvents:   12,
			wantCaughtUp: true,
			wantStop:     sync.DrainStopCaughtUp,
		},
		{
			name:         "exact multiple needs a final empty fetch",
			total:        10,
			batchSize:    5,
			maxBatches:   10,
			wantBatches:  2,
			wantEvents:   10,
			wantCaughtUp: true,
			wantStop:     sync.DrainStopCaughtUp,
		},
		{
			name:         "stops at max batches with backlog remaining",
			total:        100,
			batchSize:    5,
			maxBatches:   3,
			wantBatches:  3,
			wantEvents:   15,
			wantCaughtUp: false,
			wantStop:     sync.DrainStopMaxBatches,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeAnalyzer{total: tc.total}
			res, err := sync.Drain(context.Background(), sync.DrainInput{
				Cursor:     sync.ZeroCursor(),
				BatchSize:  tc.batchSize,
				MaxBatches: tc.maxBatches,
				Fetch:      fake.fetch,
				Push:       fake.push,
			})
			if err != nil {
				t.Fatalf("drain: %v", err)
			}
			if res.Batches != tc.wantBatches {
				t.Fatalf("batches=%d want=%d", res.Batches, tc.wantBatches)
			}
			if res.Events != tc.wantEvents {
				t.Fatalf("events=%d want=%d", res.Events, tc.wantEvents)
			}
			if res.CaughtUp != tc.wantCaughtUp {
				t.Fatalf("caught_up=%t want=%t", res.CaughtUp, tc.wantCaughtUp)
			}
			if res.StopCode != tc.wantStop {
				t.Fatalf("stop=%q want=%q", res.StopCode, tc.wantStop)
			}
			if len(fake.pushed) != tc.wantBatches {
				t.Fatalf("pushed=%d want=%d", len(fake.pushed), tc.wantBatches)
			}

			// Cursor must advance strictly and never revisit an event.
			prev := sync.ZeroCursor()
			seen := map[string]bool{}
			for i, cur := range fake.cursors {
				if !sync.CursorIsAfter(cur, prev) {
					t.Fatalf("batch %d cursor did not advance: %+v after %+v", i, cur, prev)
				}
				prev = cur
			}
			for _, batch := range fake.pushed {
				for _, ev := range batch.Events {
					if seen[ev.EventID] {
						t.Fatalf("duplicate event_id across batches: %s", ev.EventID)
					}
					seen[ev.EventID] = true
				}
			}
			if tc.wantEvents > 0 && len(seen) != tc.wantEvents {
				t.Fatalf("unique events=%d want=%d", len(seen), tc.wantEvents)
			}
		})
	}
}

func TestDrainEmptyFetchDoesNotAdvanceCursor(t *testing.T) {
	start := sync.CompositeCursor{
		LogTime:        drainBaseTime,
		SessionID:      "sess-1",
		SessionLineNum: 863,
	}
	fake := &fakeAnalyzer{total: 0}
	res, err := sync.Drain(context.Background(), sync.DrainInput{
		Cursor:     start,
		BatchSize:  500,
		MaxBatches: 5,
		Fetch:      fake.fetch,
		Push:       fake.push,
	})
	if err != nil {
		t.Fatalf("drain: %v", err)
	}
	if len(fake.pushed) != 0 {
		t.Fatalf("pushed=%d want 0 on empty fetch", len(fake.pushed))
	}
	if !res.Cursor.LogTime.Equal(start.LogTime) ||
		res.Cursor.SessionID != start.SessionID ||
		res.Cursor.SessionLineNum != start.SessionLineNum {
		t.Fatalf("cursor moved on empty fetch: %+v want %+v", res.Cursor, start)
	}
}

func TestDrainStopsWithoutAdvancingWhenPushFails(t *testing.T) {
	pushErr := errors.New("main-server rejected batch")
	fake := &fakeAnalyzer{total: 100, pushErr: pushErr, pushAfter: 2}
	res, err := sync.Drain(context.Background(), sync.DrainInput{
		Cursor:     sync.ZeroCursor(),
		BatchSize:  5,
		MaxBatches: 10,
		Fetch:      fake.fetch,
		Push:       fake.push,
	})
	if !errors.Is(err, pushErr) {
		t.Fatalf("err=%v want push error", err)
	}
	if res.Batches != 2 {
		t.Fatalf("batches=%d want 2 persisted before failure", res.Batches)
	}
	// Cursor reflects only the two batches that were accepted.
	want := sync.CursorAfterEvents(fake.pushed[1].Events)
	if !res.Cursor.LogTime.Equal(want.LogTime) || res.Cursor.SessionLineNum != want.SessionLineNum {
		t.Fatalf("cursor=%+v want=%+v", res.Cursor, want)
	}
}

func TestDrainRespectsDeadline(t *testing.T) {
	fake := &fakeAnalyzer{total: 1000}
	res, err := sync.Drain(context.Background(), sync.DrainInput{
		Cursor:     sync.ZeroCursor(),
		BatchSize:  5,
		MaxBatches: 100,
		Deadline:   time.Now().Add(-time.Second),
		Fetch:      fake.fetch,
		Push:       fake.push,
	})
	if err != nil {
		t.Fatalf("drain: %v", err)
	}
	if res.Batches != 0 || res.StopCode != sync.DrainStopDeadline {
		t.Fatalf("batches=%d stop=%q want 0/%s", res.Batches, res.StopCode, sync.DrainStopDeadline)
	}
}

func TestDrainRejectsNonAdvancingCursor(t *testing.T) {
	// Fetch always returns the same event, so the cursor can never move.
	stuck := buildDrainEvents(0, 1)
	var pushes int
	_, err := sync.Drain(context.Background(), sync.DrainInput{
		Cursor:     sync.CursorAfterEvents(stuck),
		BatchSize:  1,
		MaxBatches: 50,
		Fetch: func(context.Context, sync.CompositeCursor, int) (sync.DrainBatch, error) {
			return sync.DrainBatch{Events: stuck, RowCount: 1}, nil
		},
		Push: func(context.Context, sync.DrainBatch, sync.CompositeCursor) error {
			pushes++
			return nil
		},
	})
	if err == nil {
		t.Fatal("expected error when cursor cannot advance")
	}
	if pushes != 0 {
		t.Fatalf("pushes=%d want 0 when cursor does not advance", pushes)
	}
}

func TestCursorIsAfter(t *testing.T) {
	base := sync.CompositeCursor{LogTime: drainBaseTime, SessionID: "bbb", SessionLineNum: 5}
	cases := []struct {
		name string
		cur  sync.CompositeCursor
		want bool
	}{
		{name: "later log_time", cur: sync.CompositeCursor{LogTime: drainBaseTime.Add(time.Second), SessionID: "aaa"}, want: true},
		{name: "earlier log_time", cur: sync.CompositeCursor{LogTime: drainBaseTime.Add(-time.Second), SessionID: "zzz"}, want: false},
		{name: "same time greater session", cur: sync.CompositeCursor{LogTime: drainBaseTime, SessionID: "ccc", SessionLineNum: 1}, want: true},
		{name: "same time lesser session", cur: sync.CompositeCursor{LogTime: drainBaseTime, SessionID: "aaa", SessionLineNum: 999}, want: false},
		{name: "same session greater line", cur: sync.CompositeCursor{LogTime: drainBaseTime, SessionID: "bbb", SessionLineNum: 6}, want: true},
		{name: "identical position", cur: base, want: false},
		{name: "same session lesser line", cur: sync.CompositeCursor{LogTime: drainBaseTime, SessionID: "bbb", SessionLineNum: 4}, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sync.CursorIsAfter(tc.cur, base); got != tc.want {
				t.Fatalf("after=%t want=%t", got, tc.want)
			}
		})
	}
}
