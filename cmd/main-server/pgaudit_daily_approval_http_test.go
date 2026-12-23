package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	mainserversvc "github.com/klouddb/klouddbshield/pkg/mainserver/service"
	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
	"github.com/klouddb/klouddbshield/pkg/reportstore"
	"github.com/klouddb/klouddbshield/pkg/repository/sqlite"
)

func TestPgauditDailyApprovalHTTP(t *testing.T) {
	ctx := context.Background()
	repo, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "pgaudit-daily-approval.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })
	app := &App{Svc: mainserversvc.New(repo)}

	targetID := "postgres:vps-host:5432:pgaudit_test"
	if err := app.Svc.PersistPgauditDailyRollups(ctx, "vps-host", pgauditdaily.DailyRollups{
		Summaries: []pgauditdaily.DailySummaryIngest{{
			SummaryDate:     "2026-10-31",
			EventCount:      4,
			PrivilegedCount: 4,
		}},
	}, nil, reportstore.PgauditSyncStateRow{
		TargetID:    targetID,
		LastLogTime: "2026-10-31T10:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}

	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/pgaudit/daily-approvals", strings.NewReader(body))
		rec := httptest.NewRecorder()
		app.pgauditDailyApprovalPutHandler(rec, req)
		return rec
	}
	report := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/pgaudit/report?report_class=privileged&from=2026-10-31&to=2026-10-31", nil)
		rec := httptest.NewRecorder()
		app.pgauditReportHandler(rec, req)
		return rec
	}

	tests := []struct {
		name       string
		body       string
		wantStatus int
		wantInBody string
	}{
		{
			name:       "invalid json",
			body:       `{`,
			wantStatus: http.StatusBadRequest,
			wantInBody: "invalid JSON",
		},
		{
			name:       "invalid status",
			body:       `{"target_id":"` + targetID + `","summary_date":"2026-10-31","report_class":"privileged","status":"rejected"}`,
			wantStatus: http.StatusBadRequest,
			wantInBody: "invalid approval status",
		},
		{
			name:       "invalid class",
			body:       `{"target_id":"` + targetID + `","summary_date":"2026-10-31","report_class":"other","status":"pending"}`,
			wantStatus: http.StatusBadRequest,
			wantInBody: "invalid report_class",
		},
		{
			name:       "save pending",
			body:       `{"target_id":"` + targetID + `","summary_date":"2026-10-31","report_class":"privileged","status":"pending"}`,
			wantStatus: http.StatusOK,
			wantInBody: `"status":"pending"`,
		},
		{
			name:       "update approved",
			body:       `{"target_id":"` + targetID + `","host":"vps-host","summary_date":"2026-10-31","report_class":"privileged","status":"approved"}`,
			wantStatus: http.StatusOK,
			wantInBody: `"status":"approved"`,
		},
		{
			name:       "update not_required",
			body:       `{"target_id":"` + targetID + `","summary_date":"2026-10-31","report_class":"privileged","status":"not_required"}`,
			wantStatus: http.StatusOK,
			wantInBody: `"status":"not_required"`,
		},
		{
			name:       "resolve target from host",
			body:       `{"host":"vps-host","summary_date":"2026-10-31","report_class":"privileged","status":"pending"}`,
			wantStatus: http.StatusOK,
			wantInBody: `"status":"pending"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := put(tc.body)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.wantInBody) {
				t.Fatalf("body=%s want substring %q", rec.Body.String(), tc.wantInBody)
			}
		})
	}

	t.Run("report includes last approval", func(t *testing.T) {
		rec := report()
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp mainserversvc.PgauditDailyReportResponse
		if err := json.NewDecoder(bytes.NewReader(rec.Body.Bytes())).Decode(&resp); err != nil {
			t.Fatal(err)
		}
		if !resp.Available || len(resp.Series) != 1 || resp.Series[0].Approval == nil {
			t.Fatalf("report=%+v", resp)
		}
		if resp.Series[0].Approval.Status != pgaudit.ApprovalStatusPending {
			t.Fatalf("status=%q want pending", resp.Series[0].Approval.Status)
		}
	})
}
