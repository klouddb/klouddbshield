package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
	"github.com/klouddb/klouddbshield/pkg/postgresdb"
	"github.com/klouddb/klouddbshield/pkg/reportstore"
)

// pgauditIngestEnvelope is the shared ingest envelope; events are decoded by schema version.
type pgauditIngestEnvelope struct {
	SchemaVersion string                     `json:"schema_version"`
	Node          NodeInfo                   `json:"node"`
	Timestamp     time.Time                  `json:"timestamp"`
	TargetID      string                     `json:"target_id"`
	TargetHost    string                     `json:"target_host"`
	TargetPort    string                     `json:"target_port"`
	TargetDB      string                     `json:"target_db"`
	Trigger       string                     `json:"trigger"`
	Events        json.RawMessage            `json:"events"`
	DailyRollups  *pgauditdaily.DailyRollups `json:"daily_rollups"`
	SyncState     PgauditSyncStateView       `json:"sync_state"`
}

// PgauditIngestRequest is retained for tests that build v1 payloads with full events.
type PgauditIngestRequest struct {
	SchemaVersion string                 `json:"schema_version"`
	Node          NodeInfo               `json:"node"`
	Timestamp     time.Time              `json:"timestamp"`
	TargetID      string                 `json:"target_id"`
	TargetHost    string                 `json:"target_host"`
	TargetPort    string                 `json:"target_port"`
	TargetDB      string                 `json:"target_db"`
	Trigger       string                 `json:"trigger"`
	Events        []pgaudit.PgauditEvent `json:"events"`
	SyncState     PgauditSyncStateView   `json:"sync_state"`
}

type PgauditSyncStateView struct {
	TargetID                    string `json:"target_id"`
	LastLogTime                 string `json:"last_log_time"`
	LastSessionID               string `json:"last_session_id"`
	LastSessionLineNum          int64  `json:"last_session_line_num"`
	LastSuccessfulCollectorSync string `json:"last_successful_collector_sync,omitempty"`
	LastCollectedEventTimestamp string `json:"last_collected_event_timestamp,omitempty"`
	CollectorErrorState         string `json:"collector_error_state,omitempty"`
	PostgresMajor               int    `json:"postgres_major,omitempty"`
	PgAuditVersion              string `json:"pgaudit_version,omitempty"`
	ReadinessStatus             string `json:"readiness_status,omitempty"`
	LastAnalyzedLogTime         string `json:"last_analyzed_log_time,omitempty"`
	LastSourceAuditTimestamp    string `json:"last_source_audit_timestamp,omitempty"`
}

func (a *App) pgauditDataPostHandler(w http.ResponseWriter, r *http.Request) {
	body, err := readRequestBody(r)
	if err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	var env pgauditIngestEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	switch env.SchemaVersion {
	case "v1", "v2", "v4":
	default:
		http.Error(w, "unsupported schema", http.StatusBadRequest)
		return
	}
	if !collectorBodyTokenAllowed(env.Node.AgentConfig.Server.Token, a.ServerConfig.Token) {
		http.Error(w, "Token not matched", http.StatusBadRequest)
		return
	}
	if a.Svc == nil {
		http.Error(w, "main database not initialized", http.StatusInternalServerError)
		return
	}

	targetID := strings.TrimSpace(env.TargetID)
	if targetID == "" {
		host := strings.TrimSpace(env.TargetHost)
		port := strings.TrimSpace(env.TargetPort)
		if port == "" {
			port = "5432"
		}
		dbName := strings.TrimSpace(env.TargetDB)
		if dbName == "" {
			dbName = "postgres"
		}
		targetID = reportstore.TargetID(&postgresdb.Postgres{Host: host, Port: port, DBName: dbName})
	}

	state := reportstore.PgauditSyncStateRow{
		TargetID:                    targetID,
		LastLogTime:                 strings.TrimSpace(env.SyncState.LastLogTime),
		LastSessionID:               strings.TrimSpace(env.SyncState.LastSessionID),
		LastSessionLineNum:          env.SyncState.LastSessionLineNum,
		LastSuccessfulCollectorSync: strings.TrimSpace(env.SyncState.LastSuccessfulCollectorSync),
		LastCollectedEventTimestamp: strings.TrimSpace(env.SyncState.LastCollectedEventTimestamp),
		CollectorErrorState:         strings.TrimSpace(env.SyncState.CollectorErrorState),
		PostgresMajor:               env.SyncState.PostgresMajor,
		PgAuditVersion:              strings.TrimSpace(env.SyncState.PgAuditVersion),
		ReadinessStatus:             strings.TrimSpace(env.SyncState.ReadinessStatus),
		LastAnalyzedLogTime:         strings.TrimSpace(env.SyncState.LastAnalyzedLogTime),
		LastSourceAuditTimestamp:    strings.TrimSpace(env.SyncState.LastSourceAuditTimestamp),
	}
	if state.TargetID == "" {
		state.TargetID = strings.TrimSpace(env.SyncState.TargetID)
	}
	if state.TargetID == "" {
		http.Error(w, "target_id is required", http.StatusBadRequest)
		return
	}

	hostLabel := strings.TrimSpace(env.TargetHost)
	if env.SchemaVersion == "v4" {
		rollups := pgauditdaily.DailyRollups{}
		if env.DailyRollups != nil {
			rollups = *env.DailyRollups
		}
		var detailEvents []pgaudit.PgauditEvent
		if len(env.Events) > 0 && string(env.Events) != "null" {
			detailEvents, err = decodePgauditIngestEvents("v2", env.Events)
			if err != nil {
				http.Error(w, "invalid events", http.StatusBadRequest)
				return
			}
		}
		if err := a.Svc.PersistPgauditDailyRollups(r.Context(), hostLabel, rollups, detailEvents, state); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	events, err := decodePgauditIngestEvents(env.SchemaVersion, env.Events)
	if err != nil {
		http.Error(w, "invalid events", http.StatusBadRequest)
		return
	}
	if err := a.Svc.PersistPgauditIngest(r.Context(), events, state); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// decodePgauditIngestEvents parses events for v1 (full) or v2 (compact) and
// returns only reportable compact-shaped models for SQLite persistence.
func decodePgauditIngestEvents(schemaVersion string, raw json.RawMessage) ([]pgaudit.PgauditEvent, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	switch schemaVersion {
	case "v2":
		var compact []pgaudit.CompactReportEvent
		if err := json.Unmarshal(raw, &compact); err != nil {
			return nil, err
		}
		// Defense: drop any non-reportable rows if a buggy client sent them.
		return sync.FilterReportableModels(sync.CompactEventsToModels(compact)), nil
	default: // v1
		var full []pgaudit.PgauditEvent
		if err := json.Unmarshal(raw, &full); err != nil {
			return nil, err
		}
		return sync.FilterReportableModels(full), nil
	}
}
