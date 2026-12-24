package pgaudit

import (
	"strings"
	"time"
)

// AnalyzerLagSeconds returns floor((source - processed).Seconds()) when both
// timestamps are present. Negative deltas (clock/rotation skew) clamp to 0.
// Returns nil when either timestamp is missing/unparseable so callers can
// distinguish unavailable lag from a true zero lag.
func AnalyzerLagSeconds(sourceRFC3339, processedRFC3339 string) *int64 {
	src, okSrc := parseLagTime(sourceRFC3339)
	proc, okProc := parseLagTime(processedRFC3339)
	if !okSrc || !okProc {
		return nil
	}
	sec := int64(src.Sub(proc) / time.Second)
	if sec < 0 {
		sec = 0
	}
	return &sec
}

func parseLagTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		t, err = time.Parse(time.RFC3339Nano, raw)
	}
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}
