package sync

import (
	"context"
	"fmt"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

// DrainBatch is one fetched-and-normalized batch. RowCount is the number of
// analyzer rows the query returned, which drives the caught-up check, while
// Events is the deduplicated set actually pushed.
type DrainBatch struct {
	Events   []pgaudit.PgauditEvent
	RowCount int
}

// DrainInput wires one cron invocation of the incremental sync loop.
// Fetch reads the next batch at the given cursor. Push must persist the batch
// and only return nil once main-server has accepted it.
type DrainInput struct {
	Cursor     CompositeCursor
	BatchSize  int
	MaxBatches int
	Deadline   time.Time
	Fetch      func(ctx context.Context, cursor CompositeCursor, limit int) (DrainBatch, error)
	Push       func(ctx context.Context, batch DrainBatch, next CompositeCursor) error
}

// DrainResult reports how far one invocation progressed.
type DrainResult struct {
	Cursor   CompositeCursor
	Batches  int
	Events   int
	CaughtUp bool
	StopCode string
}

// Drain stop reasons.
const (
	DrainStopCaughtUp    = "caught_up"
	DrainStopMaxBatches  = "max_batches"
	DrainStopDeadline    = "deadline"
	DrainStopContextDone = "context_done"
)

// Drain repeatedly fetches and pushes batches until the analyzer is exhausted
// or a safety limit is hit. The cursor advances only after Push succeeds, so a
// failed or partial run resumes from the last persisted position. An empty
// fetch never advances the cursor.
func Drain(ctx context.Context, in DrainInput) (DrainResult, error) {
	if in.Fetch == nil || in.Push == nil {
		return DrainResult{Cursor: in.Cursor}, fmt.Errorf("fetch and push are required")
	}
	if in.BatchSize <= 0 {
		in.BatchSize = 500
	}
	if in.MaxBatches <= 0 {
		in.MaxBatches = 1
	}

	res := DrainResult{Cursor: in.Cursor, StopCode: DrainStopMaxBatches}
	for res.Batches < in.MaxBatches {
		if err := ctx.Err(); err != nil {
			res.StopCode = DrainStopContextDone
			return res, err
		}
		if !in.Deadline.IsZero() && !time.Now().Before(in.Deadline) {
			res.StopCode = DrainStopDeadline
			return res, nil
		}

		batch, err := in.Fetch(ctx, res.Cursor, in.BatchSize)
		if err != nil {
			return res, err
		}
		if len(batch.Events) == 0 {
			res.CaughtUp = true
			res.StopCode = DrainStopCaughtUp
			return res, nil
		}

		next := CursorAfterEvents(batch.Events)
		if !CursorIsAfter(next, res.Cursor) {
			return res, fmt.Errorf(
				"cursor did not advance past log_time=%s session=%s line=%d; refusing to loop",
				CursorBindLogTime(res.Cursor.LogTime), res.Cursor.SessionID, res.Cursor.SessionLineNum)
		}

		if err := in.Push(ctx, batch, next); err != nil {
			return res, err
		}

		res.Cursor = next
		res.Batches++
		res.Events += len(batch.Events)

		if batch.RowCount < in.BatchSize {
			res.CaughtUp = true
			res.StopCode = DrainStopCaughtUp
			return res, nil
		}
	}
	return res, nil
}

// CursorIsAfter reports whether a is strictly after b using the composite
// ordering (log_time, session_id, session_line_num).
func CursorIsAfter(a, b CompositeCursor) bool {
	if a.LogTime.After(b.LogTime) {
		return true
	}
	if !a.LogTime.Equal(b.LogTime) {
		return false
	}
	if a.SessionID != b.SessionID {
		return a.SessionID > b.SessionID
	}
	return a.SessionLineNum > b.SessionLineNum
}
