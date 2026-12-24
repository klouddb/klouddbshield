package sync

import (
	"strings"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

// CompositeCursor is the locked incremental sync position.
type CompositeCursor struct {
	LogTime        time.Time
	SessionID      string
	SessionLineNum int64
}

// ZeroCursor is the initial cursor before any events are ingested.
func ZeroCursor() CompositeCursor {
	return CompositeCursor{
		LogTime:        time.Unix(0, 0).UTC(),
		SessionID:      "",
		SessionLineNum: 0,
	}
}

// CursorFromSyncState parses stored sync state into a composite cursor.
func CursorFromSyncState(lastLogTime, lastSessionID string, lastSessionLineNum int64) CompositeCursor {
	cur := ZeroCursor()
	if t, ok := parseCursorLogTime(lastLogTime); ok {
		cur.LogTime = t
	}
	cur.SessionID = lastSessionID
	cur.SessionLineNum = lastSessionLineNum
	return cur
}

func parseCursorLogTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil && !t.IsZero() {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// CursorBindLogTime formats the cursor timestamp as UTC RFC3339Nano text
// so PostgreSQL can cast it with $1::timestamptz (same as a psql literal).
func CursorBindLogTime(t time.Time) string {
	if t.IsZero() {
		return time.Unix(0, 0).UTC().Format(time.RFC3339Nano)
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// CursorAfterEvents returns the cursor position after the last event in a batch.
func CursorAfterEvents(events []pgaudit.PgauditEvent) CompositeCursor {
	if len(events) == 0 {
		return ZeroCursor()
	}
	last := events[len(events)-1]
	return CompositeCursor{
		LogTime:        last.LogTime.UTC(),
		SessionID:      last.SessionID,
		SessionLineNum: last.SessionLineNum,
	}
}
