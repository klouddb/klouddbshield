package sync

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strings"
	"time"
)

// csvTailReadBytes is the maximum number of bytes read from the end of a CSV
// log file when probing T_source. Historical backlog is never scanned.
const csvTailReadBytes = 128 * 1024

// postgresCSVLogTimeLayouts covers common csvlog log_time formats.
var postgresCSVLogTimeLayouts = []string{
	"2006-01-02 15:04:05.999999 -07",
	"2006-01-02 15:04:05.999999-07",
	"2006-01-02 15:04:05.999999 MST",
	"2006-01-02 15:04:05.999999",
	"2006-01-02 15:04:05 -07",
	"2006-01-02 15:04:05-07",
	"2006-01-02 15:04:05 MST",
	"2006-01-02 15:04:05",
	time.RFC3339Nano,
	time.RFC3339,
}

// LatestTimestampFromCSVTail finds the newest parseable log_time among complete
// CSV log lines in a tail buffer. An incomplete final line (no trailing newline
// while the file is still being written) is ignored so a partial write is never
// treated as T_source. Malformed rows are skipped. Returns nil when no usable
// timestamp exists.
func LatestTimestampFromCSVTail(tail []byte) (*time.Time, error) {
	if len(tail) == 0 {
		return nil, nil
	}

	tail = bytes.ReplaceAll(tail, []byte("\r\n"), []byte("\n"))
	tail = bytes.ReplaceAll(tail, []byte("\r"), []byte("\n"))

	complete := completeCSVLines(tail)
	for i := len(complete) - 1; i >= 0; i-- {
		line := strings.TrimSpace(complete[i])
		if line == "" {
			continue
		}
		ts, err := parsePostgresCSVLogTime(line)
		if err != nil {
			continue
		}
		t := ts.UTC()
		return &t, nil
	}
	return nil, nil
}

// completeCSVLines returns only fully terminated lines. If the buffer does not
// end with a newline, the trailing fragment is dropped (active writer case).
func completeCSVLines(tail []byte) []string {
	if len(tail) == 0 {
		return nil
	}
	endsWithNL := tail[len(tail)-1] == '\n'
	parts := bytes.Split(tail, []byte("\n"))
	if !endsWithNL && len(parts) > 0 {
		parts = parts[:len(parts)-1]
	}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		out = append(out, string(p))
	}
	return out
}

func parsePostgresCSVLogTime(line string) (time.Time, error) {
	r := csv.NewReader(strings.NewReader(line))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	fields, err := r.Read()
	if err != nil || len(fields) == 0 {
		return time.Time{}, fmt.Errorf("malformed csv row")
	}
	raw := strings.TrimSpace(fields[0])
	if raw == "" {
		return time.Time{}, fmt.Errorf("empty log_time")
	}
	for _, layout := range postgresCSVLogTimeLayouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), nil
		}
	}
	if strings.HasSuffix(raw, " UTC") {
		trimmed := strings.TrimSpace(strings.TrimSuffix(raw, " UTC"))
		for _, layout := range []string{
			"2006-01-02 15:04:05.999999",
			"2006-01-02 15:04:05",
		} {
			if t, err := time.ParseInLocation(layout, trimmed, time.UTC); err == nil {
				return t.UTC(), nil
			}
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized log_time %q", raw)
}
