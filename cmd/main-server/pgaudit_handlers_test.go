package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gorilla/mux"

	mainserversvc "github.com/klouddb/klouddbshield/pkg/mainserver/service"
	"github.com/klouddb/klouddbshield/pkg/repository/sqlite"
)

func TestPgauditHandlersContract(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "pgaudit-http.db")
	repo, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = repo.Close() }()

	app := &App{Svc: mainserversvc.New(repo)}

	t.Run("invalid from returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/pgaudit/role-changes?from=not-rfc3339", nil)
		rec := httptest.NewRecorder()
		app.pgauditRoleChangesHandler(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("not configured returns 503 with available false", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/pgaudit/privileged-activity", nil)
		rec := httptest.NewRecorder()
		app.pgauditPrivilegedActivityHandler(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status=%d", rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `"available":false`) {
			t.Fatalf("body=%s", body)
		}
		if !strings.Contains(body, `"items":[]`) && !strings.Contains(body, `"items": []`) {
			t.Fatalf("expected empty items: %s", body)
		}
	})

	t.Run("approval missing event returns 404", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPut, "/api/pgaudit/approvals/missing-id", strings.NewReader(`{"status":"pending"}`))
		req = mux.SetURLVars(req, map[string]string{"eventId": "missing-id"})
		rec := httptest.NewRecorder()
		app.pgauditApprovalPutHandler(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	})
}
