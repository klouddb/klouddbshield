package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/mux"

	mainserversvc "github.com/klouddb/klouddbshield/pkg/mainserver/service"
	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/repository/sqlite"
)

const pgauditCollectorTestToken = "collector-test-token-story7"

func newPgauditCollectorHTTPTestApp(t *testing.T) *App {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "pgaudit-collector-http.db")
	repo, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	return &App{
		Svc:          mainserversvc.New(repo),
		Repo:         repo,
		ServerConfig: ServerConfig{Token: pgauditCollectorTestToken},
	}
}

func newPgauditCollectorHTTPRouter(app *App) http.Handler {
	r := mux.NewRouter()
	r.HandleFunc("/api/collector/pgaudit", app.requireCollectorToken(app.pgauditDataPostHandler)).Methods(http.MethodPost)
	r.HandleFunc("/api/collector/pgaudit/sync-state", app.requireCollectorToken(app.pgauditSyncStateHandler)).Methods(http.MethodGet)
	return r
}

func collectorAuthHeader(token string) string {
	if token == "" {
		return ""
	}
	return "Bearer " + token
}

func buildPgauditIngestRequest(eventID, targetID, schemaVersion string, bodyToken string) PgauditIngestRequest {
	ts := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	syncTS := time.Date(2026, 3, 15, 12, 5, 0, 0, time.UTC)
	return PgauditIngestRequest{
		SchemaVersion: schemaVersion,
		Timestamp:     time.Now().UTC(),
		TargetID:      targetID,
		TargetHost:    "db1.example.com",
		TargetPort:    "5432",
		TargetDB:      "postgres",
		Trigger:       "cron",
		Events: []pgaudit.PgauditEvent{{
			EventID:        eventID,
			Timestamp:      ts,
			Host:           "db1.example.com",
			TargetID:       targetID,
			User:           "postgres",
			SessionID:      "sess-http-collector",
			LogTime:        ts,
			SessionLineNum: 42,
			Action:         "SELECT",
			Statement:      "SELECT 1",
			ReportClass:    pgaudit.ReportClassPrivileged,
			IsPrivileged:   true,
		}},
		SyncState: PgauditSyncStateView{
			TargetID:                    targetID,
			LastLogTime:                 syncTS.Format(time.RFC3339),
			LastSessionID:               "sess-http-collector",
			LastSessionLineNum:          42,
			LastSuccessfulCollectorSync: syncTS.Format(time.RFC3339),
			LastCollectedEventTimestamp: ts.Format(time.RFC3339),
			ReadinessStatus:             string(pgaudit.ReadinessReady),
			PgAuditVersion:              "18.0",
			PostgresMajor:               18,
		},
		Node: NodeInfo{
			ID:   "node-collector-http",
			Name: "collector-host",
			IP:   "127.0.0.1",
			AgentConfig: AgentConfig{
				Agent: struct {
					ID string `json:"id"`
				}{ID: "node-collector-http"},
				Server: struct {
					URL   string `json:"url"`
					Token string `json:"token,omitempty"`
				}{URL: "https://localhost:8081", Token: bodyToken},
				Node: struct {
					Hostname    string `json:"hostname"`
					IP          string `json:"ip"`
					Environment string `json:"environment"`
					Role        string `json:"role"`
				}{Hostname: "collector-host", IP: "127.0.0.1"},
			},
		},
	}
}

func postPgauditIngest(handler http.Handler, token string, req PgauditIngestRequest) *httptest.ResponseRecorder {
	body, _ := json.Marshal(req)
	httpReq := httptest.NewRequest(http.MethodPost, "/api/collector/pgaudit", bytes.NewReader(body))
	if token != "" {
		httpReq.Header.Set("Authorization", collectorAuthHeader(token))
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httpReq)
	return rec
}

func getPgauditSyncState(handler http.Handler, token, targetID string) *httptest.ResponseRecorder {
	url := "/api/collector/pgaudit/sync-state?target_id=" + targetID
	httpReq := httptest.NewRequest(http.MethodGet, url, nil)
	if token != "" {
		httpReq.Header.Set("Authorization", collectorAuthHeader(token))
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httpReq)
	return rec
}

func TestPgauditCollectorHTTPRoutes(t *testing.T) {
	app := newPgauditCollectorHTTPTestApp(t)
	handler := newPgauditCollectorHTTPRouter(app)
	ctx := context.Background()

	targetID := "postgres:db1.example.com:5432:postgres"
	eventID := "evt-collector-http-1"

	t.Run("missing bearer token returns 401", func(t *testing.T) {
		req := buildPgauditIngestRequest(eventID, targetID, "v1", pgauditCollectorTestToken)
		rec := postPgauditIngest(handler, "", req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST status=%d body=%s", rec.Code, rec.Body.String())
		}
		rec = getPgauditSyncState(handler, "", targetID)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("invalid bearer token returns 401", func(t *testing.T) {
		req := buildPgauditIngestRequest(eventID, targetID, "v1", pgauditCollectorTestToken)
		rec := postPgauditIngest(handler, "wrong-token", req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST status=%d body=%s", rec.Code, rec.Body.String())
		}
		rec = getPgauditSyncState(handler, "wrong-token", targetID)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET status=%d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("invalid schema_version returns 400", func(t *testing.T) {
		req := buildPgauditIngestRequest(eventID, targetID, "v0", pgauditCollectorTestToken)
		rec := postPgauditIngest(handler, pgauditCollectorTestToken, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if body := rec.Body.String(); body != "unsupported schema\n" {
			t.Fatalf("body=%q", body)
		}
	})

	t.Run("valid ingest persists event and sync cursor", func(t *testing.T) {
		req := buildPgauditIngestRequest(eventID, targetID, "v1", pgauditCollectorTestToken)
		rec := postPgauditIngest(handler, pgauditCollectorTestToken, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST status=%d body=%s", rec.Code, rec.Body.String())
		}

		ev, err := app.Repo.GetPgauditEventByEventID(ctx, eventID)
		if err != nil {
			t.Fatal(err)
		}
		if ev == nil || ev.EventID != eventID {
			t.Fatalf("event missing: %+v", ev)
		}

		state, err := app.Svc.GetPgauditSyncState(ctx, targetID)
		if err != nil {
			t.Fatal(err)
		}
		if state == nil || state.LastSessionID != "sess-http-collector" || state.LastSessionLineNum != 42 {
			t.Fatalf("sync state=%+v", state)
		}

		rec = getPgauditSyncState(handler, pgauditCollectorTestToken, targetID)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET status=%d body=%s", rec.Code, rec.Body.String())
		}
		var view PgauditSyncStateView
		if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
			t.Fatal(err)
		}
		if view.TargetID != targetID || view.LastSessionID != "sess-http-collector" || view.LastSessionLineNum != 42 {
			t.Fatalf("GET view=%+v", view)
		}
	})

	t.Run("duplicate event_id is idempotent", func(t *testing.T) {
		dupID := "evt-collector-http-dup"
		req := buildPgauditIngestRequest(dupID, targetID, "v1", pgauditCollectorTestToken)
		rec := postPgauditIngest(handler, pgauditCollectorTestToken, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("first POST status=%d body=%s", rec.Code, rec.Body.String())
		}
		rec = postPgauditIngest(handler, pgauditCollectorTestToken, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("second POST status=%d body=%s", rec.Code, rec.Body.String())
		}
		ev, err := app.Repo.GetPgauditEventByEventID(ctx, dupID)
		if err != nil {
			t.Fatal(err)
		}
		if ev == nil {
			t.Fatal("expected event after duplicate ingest")
		}
	})

	t.Run("v2 compact ingest stores reportable only", func(t *testing.T) {
		ts := time.Date(2026, 3, 15, 13, 0, 0, 0, time.UTC)
		payload := map[string]any{
			"schema_version": "v2",
			"timestamp":      time.Now().UTC(),
			"target_id":      targetID,
			"target_host":    "db1.example.com",
			"target_port":    "5432",
			"target_db":      "postgres",
			"trigger":        "cron",
			"events": []pgaudit.CompactReportEvent{
				{
					EventID: "evt-v2-noise", Timestamp: ts, TargetID: targetID,
					User: "app", Host: "db1.example.com", Action: "SELECT", Statement: "SELECT 1",
				},
				{
					EventID: "evt-v2-schema", Timestamp: ts, TargetID: targetID,
					User: "migrator", Host: "db1.example.com", Database: "app",
					Action: "CREATE TABLE", Object: "public.t", Statement: "CREATE TABLE public.t(id int)",
					ActivityClass: pgaudit.ActivityClassSchemaChange,
				},
			},
			"sync_state": PgauditSyncStateView{
				TargetID: targetID, LastLogTime: ts.Format(time.RFC3339),
				LastSessionID: "sess-v2", LastSessionLineNum: 9,
				LastSuccessfulCollectorSync: ts.Format(time.RFC3339),
				ReadinessStatus:             string(pgaudit.ReadinessReady),
			},
			"node": NodeInfo{
				ID: "node-v2", Name: "collector-host", IP: "127.0.0.1",
				AgentConfig: AgentConfig{
					Agent: struct {
						ID string `json:"id"`
					}{ID: "node-v2"},
					Server: struct {
						URL   string `json:"url"`
						Token string `json:"token,omitempty"`
					}{URL: "https://localhost:8081", Token: pgauditCollectorTestToken},
				},
			},
		}
		body, _ := json.Marshal(payload)
		httpReq := httptest.NewRequest(http.MethodPost, "/api/collector/pgaudit", bytes.NewReader(body))
		httpReq.Header.Set("Authorization", collectorAuthHeader(pgauditCollectorTestToken))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httpReq)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		noise, err := app.Repo.GetPgauditEventByEventID(ctx, "evt-v2-noise")
		if err != nil {
			t.Fatal(err)
		}
		if noise != nil {
			t.Fatal("non-reportable compact event must not be stored")
		}
		ev, err := app.Repo.GetPgauditEventByEventID(ctx, "evt-v2-schema")
		if err != nil || ev == nil {
			t.Fatalf("schema event missing: %v %+v", err, ev)
		}
		if ev.UserName != "migrator" {
			t.Fatalf("user=%q", ev.UserName)
		}
	})

	t.Run("v4 daily rollups persist summaries not events", func(t *testing.T) {
		ts := time.Date(2026, 10, 31, 10, 0, 0, 0, time.UTC)
		payload := map[string]any{
			"schema_version": "v4",
			"timestamp":      time.Now().UTC(),
			"target_id":      targetID,
			"target_host":    "db1.example.com",
			"target_port":    "5432",
			"target_db":      "postgres",
			"trigger":        "cron",
			"daily_rollups": map[string]any{
				"summaries": []map[string]any{{
					"summary_date":     "2026-10-31",
					"event_count":      3,
					"privileged_count": 3,
				}},
				"users": []map[string]any{{
					"summary_date": "2026-10-31",
					"report_class": "privileged",
					"user_name":    "postgres",
					"count":        3,
				}},
			},
			"sync_state": PgauditSyncStateView{
				TargetID: targetID, LastLogTime: ts.Format(time.RFC3339),
				LastSessionID: "sess-v4", LastSessionLineNum: 11,
				LastSuccessfulCollectorSync: ts.Format(time.RFC3339),
				ReadinessStatus:             string(pgaudit.ReadinessReady),
			},
			"node": NodeInfo{
				ID: "node-v4", Name: "collector-host", IP: "127.0.0.1",
				AgentConfig: AgentConfig{
					Agent: struct {
						ID string `json:"id"`
					}{ID: "node-v4"},
					Server: struct {
						URL   string `json:"url"`
						Token string `json:"token,omitempty"`
					}{URL: "https://localhost:8081", Token: pgauditCollectorTestToken},
				},
			},
		}
		body, _ := json.Marshal(payload)
		httpReq := httptest.NewRequest(http.MethodPost, "/api/collector/pgaudit", bytes.NewReader(body))
		httpReq.Header.Set("Authorization", collectorAuthHeader(pgauditCollectorTestToken))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httpReq)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		rep, err := app.Svc.PgauditDailyReport(ctx, mainserversvc.PgauditDailyReportFilter{
			Host:        "db1.example.com",
			ReportClass: pgaudit.ReportClassPrivileged,
			From:        "2026-10-31",
			To:          "2026-10-31",
		})
		if err != nil {
			t.Fatal(err)
		}
		if !rep.Available || rep.Total != 3 {
			t.Fatalf("daily report=%+v", rep)
		}
	})
}

func TestPgauditCollectorHTTPNoServerToken(t *testing.T) {
	app := newPgauditCollectorHTTPTestApp(t)
	app.ServerConfig.Token = ""
	handler := newPgauditCollectorHTTPRouter(app)

	req := buildPgauditIngestRequest("evt-no-token", "postgres:db1.example.com:5432:postgres", "v1", "")
	rec := postPgauditIngest(handler, "any-token", req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}
