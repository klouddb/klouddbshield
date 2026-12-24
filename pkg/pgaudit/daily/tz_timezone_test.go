package daily

import (
	"testing"
	"time"
)

func TestSummaryDateUsesSelectedTimezone(t *testing.T) {
	utc := time.Date(2026, 10, 30, 20, 0, 0, 0, time.UTC)
	if got := SummaryDateIST(utc); got != "2026-10-31" {
		t.Fatalf("IST date=%q", got)
	}
	loc, err := LocationFor("UTC")
	if err != nil {
		t.Fatal(err)
	}
	if got := SummaryDate(utc, loc); got != "2026-10-30" {
		t.Fatalf("UTC date=%q", got)
	}
}

func TestNormalizeTimezone(t *testing.T) {
	got, err := NormalizeTimezone("")
	if err != nil || got != DefaultTimezoneName {
		t.Fatalf("empty timezone=%q err=%v", got, err)
	}
	if _, err := NormalizeTimezone("Not/AZone"); err == nil {
		t.Fatal("expected invalid timezone")
	}
}
