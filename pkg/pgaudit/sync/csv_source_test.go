package sync_test

import (
	"context"
	"testing"

	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
)

func TestProbeSourceAuditTimestampNilDB(t *testing.T) {
	t.Parallel()
	res := sync.ProbeSourceAuditTimestamp(context.Background(), nil)
	if res.Timestamp != nil {
		t.Fatal("expected no timestamp")
	}
	if res.Error == "" {
		t.Fatal("expected error for nil db")
	}
}
