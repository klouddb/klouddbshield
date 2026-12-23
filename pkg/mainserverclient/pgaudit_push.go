package mainserverclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/klouddb/klouddbshield/pkg/config"
	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
	"github.com/klouddb/klouddbshield/pkg/postgresdb"
	"github.com/klouddb/klouddbshield/pkg/reportstore"
)

// PgauditSyncStateResponse is returned by GET /api/collector/pgaudit/sync-state.
type PgauditSyncStateResponse struct {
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

// Pgaudit ingest schema versions.
const (
	PgauditIngestSchemaV1 = "v1" // full PgauditEvent (legacy)
	PgauditIngestSchemaV2 = "v2" // compact reportable events only
	PgauditIngestSchemaV4 = "v4" // IST daily rollups + optional compact events for dashboard detail
)

// PgauditIngestRequest is posted to /api/collector/pgaudit (schema v2/v4).
type PgauditIngestRequest struct {
	SchemaVersion string                       `json:"schema_version"`
	Node          NodeInfo                     `json:"node"`
	Timestamp     time.Time                    `json:"timestamp"`
	TargetID      string                       `json:"target_id"`
	TargetHost    string                       `json:"target_host"`
	TargetPort    string                       `json:"target_port"`
	TargetDB      string                       `json:"target_db"`
	Trigger       string                       `json:"trigger"`
	Events        []pgaudit.CompactReportEvent `json:"events,omitempty"`
	DailyRollups  *pgauditdaily.DailyRollups   `json:"daily_rollups,omitempty"`
	SyncState     PgauditSyncStateResponse     `json:"sync_state"`
}

// GetPgauditSyncState fetches composite cursor state for a target from main-server.
func (c *Client) GetPgauditSyncState(ctx context.Context, targetID string) (*PgauditSyncStateResponse, error) {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return nil, fmt.Errorf("target_id is required")
	}
	u, err := url.Parse(c.baseURL + "/api/collector/pgaudit/sync-state")
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("target_id", targetID)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("GET /api/collector/pgaudit/sync-state: HTTP %d (%s)",
			resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out PgauditSyncStateResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PushPgauditIngest posts compact reportable events and sync state to main-server.
// events may be empty when a source range contained no dashboard-reportable rows;
// sync_state still advances the cursor.
func PushPgauditIngest(ctx context.Context, cnf *config.Config, client *Client, pg *postgresdb.Postgres, events []pgaudit.CompactReportEvent, syncState PgauditSyncStateResponse, trigger string) error {
	if cnf == nil || client == nil || pg == nil {
		return nil
	}
	port := pg.Port
	if port == "" {
		port = "5432"
	}
	trigger = strings.TrimSpace(trigger)
	if trigger == "" {
		trigger = "cron"
	}
	host := reportstore.ResolveTargetHost(pg.Host, client.Hostname())
	pgResolved := *pg
	pgResolved.Host = host
	if events == nil {
		events = []pgaudit.CompactReportEvent{}
	}

	req := PgauditIngestRequest{
		SchemaVersion: PgauditIngestSchemaV2,
		Timestamp:     time.Now().UTC(),
		TargetID:      reportstore.TargetID(&pgResolved),
		TargetHost:    host,
		TargetPort:    port,
		TargetDB:      pg.DBName,
		Trigger:       trigger,
		Events:        events,
		SyncState:     syncState,
	}
	req.Node = NodeInfo{
		ID:   client.NodeID(),
		Name: client.Hostname(),
		IP:   client.Hostname(),
	}
	req.Node.AgentConfig.Agent.ID = client.NodeID()
	req.Node.AgentConfig.Server.URL = cnf.MainServer.URL
	req.Node.AgentConfig.Server.Token = cnf.MainServer.Token
	req.Node.AgentConfig.Node.Hostname = client.Hostname()
	req.Node.AgentConfig.Node.IP = client.Hostname()
	if syncState.TargetID == "" {
		req.SyncState.TargetID = req.TargetID
	}
	return client.send(ctx, "/api/collector/pgaudit", req)
}

// PushPgauditDailyRollups posts v4 IST daily summaries plus optional compact events and sync state.
func PushPgauditDailyRollups(ctx context.Context, cnf *config.Config, client *Client, pg *postgresdb.Postgres, rollups pgauditdaily.DailyRollups, events []pgaudit.CompactReportEvent, syncState PgauditSyncStateResponse, trigger string) error {
	if cnf == nil || client == nil || pg == nil {
		return nil
	}
	port := pg.Port
	if port == "" {
		port = "5432"
	}
	trigger = strings.TrimSpace(trigger)
	if trigger == "" {
		trigger = "cron"
	}
	host := reportstore.ResolveTargetHost(pg.Host, client.Hostname())
	pgResolved := *pg
	pgResolved.Host = host
	if events == nil {
		events = []pgaudit.CompactReportEvent{}
	}
	req := PgauditIngestRequest{
		SchemaVersion: PgauditIngestSchemaV4,
		Timestamp:     time.Now().UTC(),
		TargetID:      reportstore.TargetID(&pgResolved),
		TargetHost:    host,
		TargetPort:    port,
		TargetDB:      pg.DBName,
		Trigger:       trigger,
		Events:        events,
		DailyRollups:  &rollups,
		SyncState:     syncState,
	}
	req.Node = NodeInfo{
		ID:   client.NodeID(),
		Name: client.Hostname(),
		IP:   client.Hostname(),
	}
	req.Node.AgentConfig.Agent.ID = client.NodeID()
	req.Node.AgentConfig.Server.URL = cnf.MainServer.URL
	req.Node.AgentConfig.Server.Token = cnf.MainServer.Token
	req.Node.AgentConfig.Node.Hostname = client.Hostname()
	req.Node.AgentConfig.Node.IP = client.Hostname()
	if syncState.TargetID == "" {
		req.SyncState.TargetID = req.TargetID
	}
	return client.send(ctx, "/api/collector/pgaudit", req)
}
