package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"

	mainserversvc "github.com/klouddb/klouddbshield/pkg/mainserver/service"
	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/repository/sqlite"
)

func seedHandlerTestEvent(t *testing.T, app *App, eventID string) {
	t.Helper()
	ctx := context.Background()
	ts := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	ev := pgaudit.PgauditEvent{
		EventID:        eventID,
		Timestamp:      ts,
		Host:           "db1.example.com",
		TargetID:       "postgres:db1.example.com:5434:pgaudit_test",
		User:           "postgres",
		SessionID:      "sess-h",
		LogTime:        ts,
		SessionLineNum: 1,
		ReportClass:    pgaudit.ReportClassPrivileged,
	}
	if err := app.Svc.Repo.PersistPgauditEventsBatch(ctx, []pgaudit.PgauditEvent{ev}); err != nil {
		t.Fatal(err)
	}
}

func TestPgauditApprovalHandlerWorkflow(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "pgaudit-approval-http.db")
	repo, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()

	app := &App{Svc: mainserversvc.New(repo)}
	eventID := "evt-approval-handler-1"
	seedHandlerTestEvent(t, app, eventID)

	statuses := []string{
		pgaudit.ApprovalStatusApproved,
		pgaudit.ApprovalStatusPending,
		pgaudit.ApprovalStatusNotRequired,
	}
	for _, status := range statuses {
		body := `{"status":"` + status + `"}`
		req := httptest.NewRequest(http.MethodPut, "/api/pgaudit/approvals/"+eventID, strings.NewReader(body))
		req = mux.SetURLVars(req, map[string]string{"eventId": eventID})
		rec := httptest.NewRecorder()
		app.pgauditApprovalPutHandler(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status %s: code=%d body=%s", status, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), `"status":"`+status+`"`) {
			t.Fatalf("body=%s", rec.Body.String())
		}
	}

	t.Run("invalid status returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "/api/pgaudit/approvals/"+eventID, strings.NewReader(`{"status":"rejected"}`))
		req = mux.SetURLVars(req, map[string]string{"eventId": eventID})
		rec := httptest.NewRecorder()
		app.pgauditApprovalPutHandler(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})
}
