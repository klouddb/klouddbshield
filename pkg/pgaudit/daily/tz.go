package daily

import (
	"fmt"
	"strings"
	"time"

	_ "time/tzdata"
)

const (
	// DefaultTimezoneName is used when main-server has no saved dashboard timezone.
	DefaultTimezoneName = "Asia/Kolkata"
	// TimezoneName is the collector default for IST daily buckets.
	// Dashboard reports use the timezone saved on main-server.
	TimezoneName = DefaultTimezoneName
	dateLayout   = "2006-01-02"
)

var reportLocation *time.Location

func init() {
	loc, err := time.LoadLocation(DefaultTimezoneName)
	if err != nil {
		loc = time.FixedZone("IST", 5*3600+30*60)
	}
	reportLocation = loc
}

// Location returns the collector default location (Asia/Kolkata).
func Location() *time.Location {
	return reportLocation
}

// NormalizeTimezone returns a valid IANA timezone, or the default when empty.
func NormalizeTimezone(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return DefaultTimezoneName, nil
	}
	if _, err := time.LoadLocation(name); err != nil {
		return "", fmt.Errorf("invalid timezone %q", name)
	}
	return name, nil
}

// LocationFor returns the location for an IANA timezone name.
func LocationFor(name string) (*time.Location, error) {
	normalized, err := NormalizeTimezone(name)
	if err != nil {
		return nil, err
	}
	if normalized == DefaultTimezoneName {
		return Location(), nil
	}
	loc, err := time.LoadLocation(normalized)
	if err != nil {
		return nil, fmt.Errorf("invalid timezone %q", name)
	}
	return loc, nil
}

// IsDefaultTimezone reports whether name is empty or the collector default.
func IsDefaultTimezone(name string) bool {
	normalized, err := NormalizeTimezone(name)
	if err != nil {
		return false
	}
	return normalized == DefaultTimezoneName
}

// SummaryDate returns the calendar date (YYYY-MM-DD) for ts in loc.
func SummaryDate(ts time.Time, loc *time.Location) string {
	if ts.IsZero() {
		return ""
	}
	if loc == nil {
		loc = Location()
	}
	return ts.In(loc).Format(dateLayout)
}

// SummaryDateIST returns the IST calendar date (YYYY-MM-DD) for ts.
func SummaryDateIST(ts time.Time) string {
	return SummaryDate(ts, Location())
}

// ParseDate parses YYYY-MM-DD as midnight in loc.
func ParseDate(raw string, loc *time.Location) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, fmt.Errorf("date is required")
	}
	if loc == nil {
		loc = Location()
	}
	if t, err := time.ParseInLocation(dateLayout, raw, loc); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		y, m, d := t.In(loc).Date()
		return time.Date(y, m, d, 0, 0, 0, 0, loc), nil
	}
	return time.Time{}, fmt.Errorf("invalid date %q (use YYYY-MM-DD)", raw)
}

// ParseISTDate parses YYYY-MM-DD as midnight IST.
func ParseISTDate(raw string) (time.Time, error) {
	t, err := ParseDate(raw, Location())
	if err != nil {
		if strings.TrimSpace(raw) == "" {
			return time.Time{}, err
		}
		return time.Time{}, fmt.Errorf("invalid IST date %q (use YYYY-MM-DD)", raw)
	}
	return t, nil
}

// ParseDateRange returns inclusive dates in loc as UTC [start, endExclusive).
func ParseDateRange(from, to string, loc *time.Location) (utcStart, utcEnd time.Time, fromDate, toDate string, err error) {
	start, err := ParseDate(from, loc)
	if err != nil {
		return time.Time{}, time.Time{}, "", "", fmt.Errorf("from: %w", err)
	}
	endDay, err := ParseDate(to, loc)
	if err != nil {
		return time.Time{}, time.Time{}, "", "", fmt.Errorf("to: %w", err)
	}
	if endDay.Before(start) {
		return time.Time{}, time.Time{}, "", "", fmt.Errorf("to must be on or after from")
	}
	return start.UTC(), endDay.AddDate(0, 0, 1).UTC(), start.Format(dateLayout), endDay.Format(dateLayout), nil
}

// ParseISTDateRange returns inclusive IST dates as UTC [start, endExclusive).
func ParseISTDateRange(from, to string) (utcStart, utcEnd time.Time, fromDate, toDate string, err error) {
	return ParseDateRange(from, to, Location())
}

// IterateDates returns inclusive YYYY-MM-DD dates from fromDate to toDate in loc.
func IterateDates(fromDate, toDate string, loc *time.Location) ([]string, error) {
	start, err := ParseDate(fromDate, loc)
	if err != nil {
		return nil, err
	}
	end, err := ParseDate(toDate, loc)
	if err != nil {
		return nil, err
	}
	if end.Before(start) {
		return nil, fmt.Errorf("to must be on or after from")
	}
	var out []string
	for d := start; !d.After(end); d = d.AddDate(0, 0, 1) {
		out = append(out, d.Format(dateLayout))
	}
	return out, nil
}

// IterateISTDates returns inclusive YYYY-MM-DD dates from fromDate to toDate.
func IterateISTDates(fromDate, toDate string) ([]string, error) {
	return IterateDates(fromDate, toDate, Location())
}
