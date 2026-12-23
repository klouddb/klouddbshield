package sync_test

import (
	"testing"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
)

func TestZeroCursor(t *testing.T) {
	cur := sync.ZeroCursor()
	if !cur.LogTime.Equal(time.Unix(0, 0).UTC()) {
		t.Fatalf("log_time=%v", cur.LogTime)
	}
	if cur.SessionID != "" || cur.SessionLineNum != 0 {
		t.Fatalf("cursor=%+v", cur)
	}
}

func TestCursorFromSyncState(t *testing.T) {
	cases := []struct {
		name      string
		lastLog   string
		sessionID string
		lineNum   int64
		wantUnix  int64
		wantNano  int
		wantSess  string
		wantLine  int64
		wantZero  bool
	}{
		{
			name:      "rfc3339 seconds",
			lastLog:   "2026-03-15T12:00:00Z",
			sessionID: "sess-1",
			lineNum:   42,
			wantUnix:  time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC).Unix(),
			wantSess:  "sess-1",
			wantLine:  42,
		},
		{
			name:      "rfc3339 nano",
			lastLog:   "2026-09-01T06:19:23.847Z",
			sessionID: "6a966e6a.1fae",
			lineNum:   863,
			wantUnix:  time.Date(2026, 9, 1, 6, 19, 23, 847000000, time.UTC).Unix(),
			wantNano:  847000000,
			wantSess:  "6a966e6a.1fae",
			wantLine:  863,
		},
		{
			name:     "empty uses zero cursor time",
			wantZero: true,
		},
		{
			name:     "invalid uses zero cursor time",
			lastLog:  "not-a-time",
			wantZero: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cur := sync.CursorFromSyncState(tc.lastLog, tc.sessionID, tc.lineNum)
			if tc.wantZero {
				if !cur.LogTime.Equal(time.Unix(0, 0).UTC()) {
					t.Fatalf("log_time=%v want zero cursor", cur.LogTime)
				}
				return
			}
			if cur.SessionID != tc.wantSess || cur.SessionLineNum != tc.wantLine {
				t.Fatalf("cursor=%+v", cur)
			}
			if cur.LogTime.Unix() != tc.wantUnix || cur.LogTime.Nanosecond() != tc.wantNano {
				t.Fatalf("log_time=%v unix=%d nano=%d", cur.LogTime, cur.LogTime.Unix(), cur.LogTime.Nanosecond())
			}
		})
	}
}

func TestCursorBindLogTime(t *testing.T) {
	cases := []struct {
		name string
		in   time.Time
		want string
	}{
		{
			name: "utc seconds",
			in:   time.Date(2026, 9, 1, 6, 19, 23, 0, time.UTC),
			want: "2026-09-01T06:19:23Z",
		},
		{
			name: "utc fractional",
			in:   time.Date(2026, 9, 1, 6, 19, 23, 847000000, time.UTC),
			want: "2026-09-01T06:19:23.847Z",
		},
		{
			name: "zero uses unix epoch utc",
			in:   time.Time{},
			want: time.Unix(0, 0).UTC().Format(time.RFC3339Nano),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sync.CursorBindLogTime(tc.in)
			if got != tc.want {
				t.Fatalf("bind=%q want=%q", got, tc.want)
			}
		})
	}
}

func TestCursorAfterEvents(t *testing.T) {
	ts := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	events := []pgaudit.PgauditEvent{{
		LogTime:        ts,
		SessionID:      "s1",
		SessionLineNum: 10,
	}, {
		LogTime:        ts.Add(time.Second),
		SessionID:      "s2",
		SessionLineNum: 20,
	}}
	cur := sync.CursorAfterEvents(events)
	if cur.SessionID != "s2" || cur.SessionLineNum != 20 {
		t.Fatalf("cursor=%+v", cur)
	}
}

func TestCompositeCursorIdenticalTimestamps(t *testing.T) {
	ts := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	events := []pgaudit.PgauditEvent{
		{LogTime: ts, SessionID: "aaa", SessionLineNum: 1},
		{LogTime: ts, SessionID: "bbb", SessionLineNum: 5},
		{LogTime: ts, SessionID: "bbb", SessionLineNum: 10},
	}
	cur := sync.CursorAfterEvents(events)
	if cur.SessionID != "bbb" || cur.SessionLineNum != 10 {
		t.Fatalf("cursor=%+v want session=bbb line=10", cur)
	}

	// Tuple (log_time, session_id, session_line_num) ordering: same log_time uses session_id then line_num.
	mid := sync.CompositeCursor{LogTime: ts, SessionID: "bbb", SessionLineNum: 5}
	for _, ev := range events {
		afterMid := ev.LogTime.After(mid.LogTime) ||
			(ev.LogTime.Equal(mid.LogTime) && ev.SessionID > mid.SessionID) ||
			(ev.LogTime.Equal(mid.LogTime) && ev.SessionID == mid.SessionID && ev.SessionLineNum > mid.SessionLineNum)
		if ev.SessionID == "aaa" && afterMid {
			t.Fatalf("row session=aaa should not be after cursor session=bbb line=5")
		}
		if ev.SessionID == "bbb" && ev.SessionLineNum == 5 && afterMid {
			t.Fatalf("row at cursor position should not be strictly after cursor")
		}
		if ev.SessionID == "bbb" && ev.SessionLineNum == 10 && !afterMid {
			t.Fatalf("row session=bbb line=10 should be after cursor session=bbb line=5")
		}
	}
}
