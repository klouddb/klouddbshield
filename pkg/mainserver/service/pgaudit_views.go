package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
	"github.com/klouddb/klouddbshield/pkg/reportstore"
)

// PgauditListFilter is parsed query parameters for report list endpoints.
type PgauditListFilter struct {
	Host        string
	User        string
	Action      string
	Database    string
	Object      string
	ReportClass string
	From        string
	To          string
	Search      string
	Sort        string
	Order       string
	Page        int
	PageSize    int
}

// PgauditApprovalView is approval metadata on API responses.
type PgauditApprovalView struct {
	Status    string `json:"status"`
	TicketID  string `json:"ticket_id,omitempty"`
	Notes     string `json:"notes,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
	UpdatedBy string `json:"updated_by,omitempty"`
}

// PgauditEventItem is one event in list API responses.
type PgauditEventItem struct {
	EventID             string               `json:"event_id"`
	Timestamp           string               `json:"timestamp"`
	Host                string               `json:"host"`
	TargetID            string               `json:"target_id"`
	PostgresMajor       int                  `json:"postgres_major,omitempty"`
	PgAuditVersion      string               `json:"pgaudit_version,omitempty"`
	User                string               `json:"user"`
	ApplicationName     string               `json:"application_name,omitempty"`
	Database            string               `json:"database,omitempty"`
	DatabaseUnavailable bool                 `json:"database_unavailable"`
	SessionID           string               `json:"session_id,omitempty"`
	StatementID         int64                `json:"statement_id,omitempty"`
	SubstatementID      int64                `json:"substatement_id,omitempty"`
	LogTime             string               `json:"log_time,omitempty"`
	SessionLineNum      int64                `json:"session_line_num,omitempty"`
	Action              string               `json:"action,omitempty"`
	ObjectType          string               `json:"object_type,omitempty"`
	Object              string               `json:"object,omitempty"`
	Statement           string               `json:"statement,omitempty"`
	ReportClass         string               `json:"report_class,omitempty"`
	ActivityClass       string               `json:"activity_class,omitempty"`
	IsPrivileged        bool                 `json:"is_privileged"`
	Approval            *PgauditApprovalView `json:"approval,omitempty"`
}

// PgauditEventsResponse is the common list envelope.
type PgauditEventsResponse struct {
	Available bool               `json:"available"`
	Items     []PgauditEventItem `json:"items"`
	Total     int                `json:"total"`
	Page      int                `json:"page"`
	PageSize  int                `json:"page_size"`
	Message   string             `json:"message,omitempty"`
}

// PgauditSummaryHostRow summarizes one target/host.
type PgauditSummaryHostRow struct {
	Host                        string         `json:"host"`
	TargetID                    string         `json:"target_id"`
	TotalEvents                 int            `json:"total_events"`
	PrivilegedCount             int            `json:"privileged_count"`
	RoleChangeCount             int            `json:"role_change_count"`
	SchemaChangeCount           int            `json:"schema_change_count"`
	PiiAccessCount              int            `json:"pii_access_count"`
	ReadinessStatus             string         `json:"readiness_status,omitempty"`
	LastSuccessfulCollectorSync string         `json:"last_successful_collector_sync,omitempty"`
	LastCollectedEventTimestamp string         `json:"last_collected_event_timestamp,omitempty"`
	CollectorErrorState         string         `json:"collector_error_state,omitempty"`
	PostgresMajor               int            `json:"postgres_major,omitempty"`
	PgAuditVersion              string         `json:"pgaudit_version,omitempty"`
	CollectionHealth            map[string]any `json:"collection_health,omitempty"`
}

// PgauditSummaryResponse is GET /api/pgaudit/summary.
type PgauditSummaryResponse struct {
	Available bool                    `json:"available"`
	Hosts     []PgauditSummaryHostRow `json:"hosts"`
	Total     int                     `json:"total_events"`
	From      string                  `json:"from,omitempty"`
	To        string                  `json:"to,omitempty"`
	Timezone  string                  `json:"timezone,omitempty"`
	Message   string                  `json:"message,omitempty"`
	Note      string                  `json:"note,omitempty"`
}

// PgauditReadinessHostRow is readiness for one host/target.
type PgauditReadinessHostRow struct {
	Host                        string `json:"host"`
	TargetID                    string `json:"target_id"`
	ReadinessStatus             string `json:"readiness_status"`
	PostgresMajor               int    `json:"postgres_major,omitempty"`
	PgAuditVersion              string `json:"pgaudit_version,omitempty"`
	LastSuccessfulCollectorSync string `json:"last_successful_collector_sync,omitempty"`
	LastCollectedEventTimestamp string `json:"last_collected_event_timestamp,omitempty"`
	CollectorErrorState         string `json:"collector_error_state,omitempty"`
	CollectorSyncOK             bool   `json:"collector_sync_ok"`
	Message                     string `json:"message,omitempty"`
	LastAnalyzedLogTime         string `json:"last_analyzed_log_time,omitempty"`
	LastSourceAuditTimestamp    string `json:"last_source_audit_timestamp,omitempty"`
	AnalyzerLagSeconds          *int64 `json:"analyzer_lag_seconds"`
}

// PgauditReadinessResponse is GET /api/pgaudit/readiness.
type PgauditReadinessResponse struct {
	Available bool                      `json:"available"`
	Hosts     []PgauditReadinessHostRow `json:"hosts"`
	Message   string                    `json:"message,omitempty"`
	Note      string                    `json:"note,omitempty"`
}

// PgauditApprovalPutRequest is PUT /api/pgaudit/approvals/{eventId}.
type PgauditApprovalPutRequest struct {
	Status    string `json:"status"`
	TicketID  string `json:"ticket_id,omitempty"`
	Notes     string `json:"notes,omitempty"`
	UpdatedBy string `json:"updated_by,omitempty"`
}

// PgauditApprovalPutResponse is the approval PUT response.
type PgauditApprovalPutResponse struct {
	EventID  string              `json:"event_id"`
	Approval PgauditApprovalView `json:"approval"`
}

// PgauditDailyReportFilter is GET /api/pgaudit/report query params.
type PgauditDailyReportFilter struct {
	Host            string
	ReportClass     string
	From            string
	To              string
	DetailsPage     int
	DetailsPageSize int
}

// PgauditDailySeriesView is one IST day in the report strip.
type PgauditDailySeriesView struct {
	Date     string               `json:"date"`
	Count    int                  `json:"count"`
	Host     string               `json:"host,omitempty"`
	TargetID string               `json:"target_id,omitempty"`
	Approval *PgauditApprovalView `json:"approval,omitempty"`
}

// PgauditUserCountView is a merged user row for a scenario table.
type PgauditUserCountView struct {
	User       string `json:"user"`
	Count      int    `json:"count"`
	DaysActive int    `json:"days_active"`
	GrantCount int    `json:"grant_count,omitempty"`
	AlterCount int    `json:"alter_count,omitempty"`
}

// PgauditActionCountView is a merged action row.
type PgauditActionCountView struct {
	Action string `json:"action"`
	Count  int    `json:"count"`
}

// PgauditReportDetailItem is one dashboard detail row (requirement-aligned fields).
type PgauditReportDetailItem struct {
	Timestamp  string `json:"timestamp"`
	User       string `json:"user"`
	Action     string `json:"action"`
	Database   string `json:"database"`
	Object     string `json:"object"`
	PiiColumns string `json:"pii_columns,omitempty"`
	Statement  string `json:"statement"`
}

// PgauditDailyReportResponse is GET /api/pgaudit/report.
type PgauditDailyReportResponse struct {
	Available        bool                      `json:"available"`
	Timezone         string                    `json:"timezone"`
	ReportClass      string                    `json:"report_class"`
	From             string                    `json:"from"`
	To               string                    `json:"to"`
	Total            int                       `json:"total"`
	Series           []PgauditDailySeriesView  `json:"series"`
	Details          []PgauditReportDetailItem `json:"details"`
	DetailsTotal     int                       `json:"details_total"`
	DetailsPage      int                       `json:"details_page"`
	DetailsPageSize  int                       `json:"details_page_size"`
	DetailsTruncated bool                      `json:"details_truncated,omitempty"`
	PrivilegedUsers  []PgauditUserCountView    `json:"privileged_users,omitempty"`
	RoleActions      []PgauditActionCountView  `json:"role_actions,omitempty"`
	RoleUsers        []PgauditUserCountView    `json:"role_users,omitempty"`
	SchemaActions    []PgauditActionCountView  `json:"schema_actions,omitempty"`
	PiiActions       []PgauditActionCountView  `json:"pii_actions,omitempty"`
	PiiUsers         []PgauditUserCountView    `json:"pii_users,omitempty"`
	Message          string                    `json:"message,omitempty"`
}

// PgauditDailyApprovalPutRequest is PUT /api/pgaudit/daily-approvals.
type PgauditDailyApprovalPutRequest struct {
	TargetID    string `json:"target_id,omitempty"`
	Host        string `json:"host,omitempty"`
	SummaryDate string `json:"summary_date"`
	ReportClass string `json:"report_class"`
	Status      string `json:"status"`
	TicketID    string `json:"ticket_id,omitempty"`
	Notes       string `json:"notes,omitempty"`
	UpdatedBy   string `json:"updated_by,omitempty"`
}

// PgauditDailyApprovalPutResponse is the daily approval PUT response.
type PgauditDailyApprovalPutResponse struct {
	TargetID    string              `json:"target_id"`
	SummaryDate string              `json:"summary_date"`
	ReportClass string              `json:"report_class"`
	Approval    PgauditApprovalView `json:"approval"`
}

// PgauditDrillDownResponse documents how to fetch event detail from the DB host.
type PgauditDrillDownResponse struct {
	Available   bool   `json:"available"`
	Timezone    string `json:"timezone"`
	ReportClass string `json:"report_class"`
	Date        string `json:"date"`
	Message     string `json:"message"`
	Query       string `json:"query,omitempty"`
}

// ParsePgauditListFilter parses and validates list query parameters.
func ParsePgauditListFilter(f PgauditListFilter) (reportstore.PgauditEventFilter, error) {
	out := reportstore.PgauditEventFilter{
		Host:        strings.TrimSpace(f.Host),
		User:        strings.TrimSpace(f.User),
		Action:      strings.TrimSpace(f.Action),
		Database:    strings.TrimSpace(f.Database),
		Object:      strings.TrimSpace(f.Object),
		ReportClass: strings.TrimSpace(f.ReportClass),
		Search:      strings.TrimSpace(f.Search),
		Sort:        strings.TrimSpace(f.Sort),
		Order:       strings.TrimSpace(f.Order),
		Page:        f.Page,
		PageSize:    f.PageSize,
	}
	if from := strings.TrimSpace(f.From); from != "" {
		t, err := time.Parse(time.RFC3339, from)
		if err != nil {
			return out, fmt.Errorf("invalid from timestamp: use RFC3339 UTC")
		}
		out.From = t.UTC()
	}
	if to := strings.TrimSpace(f.To); to != "" {
		t, err := time.Parse(time.RFC3339, to)
		if err != nil {
			return out, fmt.Errorf("invalid to timestamp: use RFC3339 UTC")
		}
		out.To = t.UTC()
	}
	if out.Page < 1 {
		out.Page = 1
	}
	if out.PageSize <= 0 {
		out.PageSize = 50
	}
	if out.PageSize > 200 {
		out.PageSize = 200
	}
	if _, err := pgauditSortColumn(out.Sort); err != nil {
		return out, err
	}
	return out, nil
}

func pgauditSortColumn(sort string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(sort)) {
	case "", "timestamp":
		return "timestamp", nil
	case "user", "database", "action", "object", "host", "report_class":
		return sort, nil
	default:
		return "", fmt.Errorf("invalid sort column %q", sort)
	}
}

func eventItemFromRow(row reportstore.PgauditEventListRow) PgauditEventItem {
	ev, approval := reportstore.PgauditEventListRowToAPI(row)
	item := PgauditEventItem{
		EventID:             ev.EventID,
		Timestamp:           formatRFC3339(ev.Timestamp),
		Host:                ev.Host,
		TargetID:            ev.TargetID,
		PostgresMajor:       ev.PostgresMajor,
		PgAuditVersion:      ev.PgAuditVersion,
		User:                ev.User,
		ApplicationName:     ev.ApplicationName,
		Database:            ev.Database,
		DatabaseUnavailable: ev.DatabaseUnavailable,
		SessionID:           ev.SessionID,
		StatementID:         ev.StatementID,
		SubstatementID:      ev.SubstatementID,
		LogTime:             formatRFC3339(ev.LogTime),
		SessionLineNum:      ev.SessionLineNum,
		Action:              ev.Action,
		ObjectType:          ev.ObjectType,
		Object:              ev.Object,
		Statement:           ev.Statement,
		ReportClass:         ev.ReportClass,
		ActivityClass:       ev.ActivityClass,
		IsPrivileged:        ev.IsPrivileged,
	}
	if approval != nil {
		item.Approval = &PgauditApprovalView{
			Status:    approval.Status,
			TicketID:  approval.TicketID,
			Notes:     approval.Notes,
			UpdatedAt: approval.UpdatedAt,
			UpdatedBy: approval.UpdatedBy,
		}
	}
	return item
}

func formatRFC3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (s *Service) pgauditAvailable(ctx context.Context) (bool, error) {
	if err := s.requireRepo(); err != nil {
		return false, err
	}
	return s.Repo.PgauditConfigured(ctx)
}

// PgauditSummary returns fleet summary for the PgAudit dashboard.
// Optional from/to are inclusive IST dates (YYYY-MM-DD); when omitted, counts all stored rollups.
func (s *Service) PgauditSummary(ctx context.Context, host, from, to string) (*PgauditSummaryResponse, error) {
	resp := &PgauditSummaryResponse{
		Hosts: []PgauditSummaryHostRow{},
		Note:  pgaudit.BestEffortTelemetryNote,
	}
	ok, err := s.pgauditAvailable(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		resp.Available = false
		resp.Message = "PgAudit collection not configured."
		return resp, nil
	}
	resp.Available = true

	timezone, err := s.pgauditTimezone(ctx)
	if err != nil {
		return nil, err
	}
	loc, err := pgauditdaily.LocationFor(timezone)
	if err != nil {
		return nil, err
	}
	fromDate, toDate := "", ""
	if strings.TrimSpace(from) != "" || strings.TrimSpace(to) != "" {
		from, to = defaultReportRange(strings.TrimSpace(from), strings.TrimSpace(to), loc)
		if _, _, fromDate, toDate, err = pgauditdaily.ParseDateRange(from, to, loc); err != nil {
			return nil, err
		}
		resp.From = fromDate
		resp.To = toDate
		resp.Timezone = timezone
	}

	states, err := s.Repo.ListPgauditSyncStates(ctx)
	if err != nil {
		return nil, err
	}
	hostFilter := strings.TrimSpace(host)
	classCountsByHost := map[string]reportstore.PgauditCategoryCounts{}

	if hostFilter != "" {
		counts, err := s.Repo.CountPgauditEventCategories(ctx, hostFilter, fromDate, toDate)
		if err != nil {
			return nil, err
		}
		classCountsByHost[hostFilter] = counts
	} else {
		for _, st := range states {
			h := hostFromSyncState(st)
			if h == "" {
				continue
			}
			counts, err := s.Repo.CountPgauditEventCategories(ctx, h, fromDate, toDate)
			if err != nil {
				return nil, err
			}
			classCountsByHost[h] = counts
		}
	}

	seen := map[string]bool{}
	for _, st := range states {
		h := hostFromSyncState(st)
		if hostFilter != "" && h != hostFilter {
			continue
		}
		if h == "" {
			continue
		}
		seen[h] = true
		counts := classCountsByHost[h]
		row := summaryRowFromState(st, counts)
		resp.Hosts = append(resp.Hosts, row)
		resp.Total += row.TotalEvents
	}

	if hostFilter != "" && !seen[hostFilter] {
		counts := classCountsByHost[hostFilter]
		if counts.Total > 0 {
			row := PgauditSummaryHostRow{Host: hostFilter}
			applyClassCounts(&row, counts)
			resp.Hosts = append(resp.Hosts, row)
			resp.Total += row.TotalEvents
		}
	}

	return resp, nil
}

func hostFromSyncState(st reportstore.PgauditSyncStateRow) string {
	// target_id format: postgres:host:port:db — host is second segment when present.
	parts := strings.Split(st.TargetID, ":")
	if len(parts) >= 2 {
		return parts[1]
	}
	return ""
}

// applyClassCounts copies category totals onto a summary row. Categories
// overlap, so TotalEvents comes from COUNT(*) and is never summed from them.
func applyClassCounts(row *PgauditSummaryHostRow, counts reportstore.PgauditCategoryCounts) {
	row.TotalEvents = counts.Total
	row.PrivilegedCount = counts.Privileged
	row.RoleChangeCount = counts.RoleChange
	row.SchemaChangeCount = counts.SchemaChange
	row.PiiAccessCount = counts.PiiAccess
}

func summaryRowFromState(st reportstore.PgauditSyncStateRow, counts reportstore.PgauditCategoryCounts) PgauditSummaryHostRow {
	row := PgauditSummaryHostRow{
		Host:                        hostFromSyncState(st),
		TargetID:                    st.TargetID,
		ReadinessStatus:             st.ReadinessStatus,
		LastSuccessfulCollectorSync: st.LastSuccessfulCollectorSync,
		LastCollectedEventTimestamp: st.LastCollectedEventTimestamp,
		CollectorErrorState:         st.CollectorErrorState,
		PostgresMajor:               st.PostgresMajor,
		PgAuditVersion:              st.PgAuditVersion,
	}
	applyClassCounts(&row, counts)
	row.CollectionHealth = map[string]any{
		"readiness_status":               st.ReadinessStatus,
		"last_successful_collector_sync": st.LastSuccessfulCollectorSync,
		"last_collected_event_timestamp": st.LastCollectedEventTimestamp,
		"collector_error_state":          st.CollectorErrorState,
	}
	return row
}

// PgauditReadiness returns stored readiness/sync health per host.
func (s *Service) PgauditReadiness(ctx context.Context, host string) (*PgauditReadinessResponse, error) {
	resp := &PgauditReadinessResponse{
		Hosts: []PgauditReadinessHostRow{},
		Note:  pgaudit.BestEffortTelemetryNote,
	}
	ok, err := s.pgauditAvailable(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		resp.Available = false
		resp.Message = "PgAudit collection not configured."
		return resp, nil
	}
	resp.Available = true

	states, err := s.Repo.ListPgauditSyncStates(ctx)
	if err != nil {
		return nil, err
	}
	hostFilter := strings.TrimSpace(host)
	for _, st := range states {
		h := hostFromSyncState(st)
		if hostFilter != "" && h != hostFilter {
			continue
		}
		syncOK := strings.TrimSpace(st.LastSuccessfulCollectorSync) != ""
		msg := readinessMessage(st.ReadinessStatus)
		resp.Hosts = append(resp.Hosts, PgauditReadinessHostRow{
			Host:                        h,
			TargetID:                    st.TargetID,
			ReadinessStatus:             st.ReadinessStatus,
			PostgresMajor:               st.PostgresMajor,
			PgAuditVersion:              st.PgAuditVersion,
			LastSuccessfulCollectorSync: st.LastSuccessfulCollectorSync,
			LastCollectedEventTimestamp: st.LastCollectedEventTimestamp,
			CollectorErrorState:         st.CollectorErrorState,
			CollectorSyncOK:             syncOK,
			Message:                     msg,
			LastAnalyzedLogTime:         st.LastAnalyzedLogTime,
			LastSourceAuditTimestamp:    st.LastSourceAuditTimestamp,
			AnalyzerLagSeconds:          pgaudit.AnalyzerLagSeconds(st.LastSourceAuditTimestamp, st.LastAnalyzedLogTime),
		})
	}
	return resp, nil
}

func readinessMessage(status string) string {
	switch strings.TrimSpace(status) {
	case string(pgaudit.ReadinessReady):
		return "PgAudit collection is ready."
	case string(pgaudit.ReadinessNotConfigured):
		return "PgAudit is not fully configured (e.g. pgaudit.log may require role,ddl,write for ready status)."
	case string(pgaudit.ReadinessUnsupported):
		return "PostgreSQL major is unsupported for pgAudit."
	case string(pgaudit.ReadinessError):
		return "PgAudit readiness probe reported an error."
	default:
		return ""
	}
}

// PgauditEvents lists events with server-side filters.
func (s *Service) PgauditEvents(ctx context.Context, f reportstore.PgauditEventFilter) (*PgauditEventsResponse, error) {
	page, pageSize := f.Page, f.PageSize
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 50
	}

	resp := &PgauditEventsResponse{
		Items:    []PgauditEventItem{},
		Page:     page,
		PageSize: pageSize,
	}
	ok, err := s.pgauditAvailable(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		resp.Available = false
		resp.Message = "PgAudit collection not configured for this host."
		return resp, nil
	}
	resp.Available = true

	total, err := s.Repo.CountPgauditEventsFiltered(ctx, f)
	if err != nil {
		return nil, err
	}
	resp.Total = total

	rows, err := s.Repo.ListPgauditEvents(ctx, f)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		resp.Items = append(resp.Items, eventItemFromRow(row))
	}
	return resp, nil
}

// PutPgauditApproval updates approval metadata for an event.
func (s *Service) PutPgauditApproval(ctx context.Context, eventID string, req PgauditApprovalPutRequest) (*PgauditApprovalPutResponse, error) {
	if err := s.requireRepo(); err != nil {
		return nil, err
	}
	eventID = strings.TrimSpace(eventID)
	if eventID == "" {
		return nil, fmt.Errorf("event_id is required")
	}
	status := strings.TrimSpace(req.Status)
	switch status {
	case pgaudit.ApprovalStatusApproved, pgaudit.ApprovalStatusPending, pgaudit.ApprovalStatusNotRequired:
	default:
		return nil, fmt.Errorf("invalid approval status %q", status)
	}
	ev, err := s.Repo.GetPgauditEventByEventID(ctx, eventID)
	if err != nil {
		return nil, err
	}
	if ev == nil {
		return nil, ErrPgauditEventNotFound
	}
	now := time.Now().UTC().Format(time.RFC3339)
	row := reportstore.PgauditApprovalRow{
		EventID:   eventID,
		Status:    status,
		TicketID:  strings.TrimSpace(req.TicketID),
		Notes:     strings.TrimSpace(req.Notes),
		UpdatedAt: now,
		UpdatedBy: strings.TrimSpace(req.UpdatedBy),
	}
	if err := s.Repo.UpsertPgauditApproval(ctx, row); err != nil {
		return nil, err
	}
	return &PgauditApprovalPutResponse{
		EventID: eventID,
		Approval: PgauditApprovalView{
			Status:    row.Status,
			TicketID:  row.TicketID,
			Notes:     row.Notes,
			UpdatedAt: row.UpdatedAt,
			UpdatedBy: row.UpdatedBy,
		},
	}, nil
}

// ErrPgauditEventNotFound indicates missing event for approval PUT.
var ErrPgauditEventNotFound = errors.New("event not found")

func defaultReportRange(from, to string, loc *time.Location) (string, string) {
	if loc == nil {
		loc = pgauditdaily.Location()
	}
	now := time.Now().In(loc)
	if to == "" {
		to = now.Format("2006-01-02")
	}
	if from == "" {
		from = now.AddDate(0, 0, -9).Format("2006-01-02")
	}
	return from, to
}

// PgauditDailyReport returns a FROM–TO summarized scenario report.
func (s *Service) PgauditDailyReport(ctx context.Context, f PgauditDailyReportFilter) (*PgauditDailyReportResponse, error) {
	resp := &PgauditDailyReportResponse{
		Timezone:    pgauditdaily.DefaultTimezoneName,
		ReportClass: strings.TrimSpace(f.ReportClass),
		Series:      []PgauditDailySeriesView{},
		Details:     []PgauditReportDetailItem{},
	}
	ok, err := s.pgauditAvailable(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		resp.Available = false
		resp.Message = "PgAudit collection not configured."
		return resp, nil
	}
	timezone, err := s.pgauditTimezone(ctx)
	if err != nil {
		return nil, err
	}
	loc, err := pgauditdaily.LocationFor(timezone)
	if err != nil {
		return nil, err
	}
	resp.Timezone = timezone
	from, to := defaultReportRange(strings.TrimSpace(f.From), strings.TrimSpace(f.To), loc)
	row, err := s.Repo.QueryPgauditDailyReport(ctx, reportstore.PgauditDailyReportFilter{
		Host:        strings.TrimSpace(f.Host),
		ReportClass: strings.TrimSpace(f.ReportClass),
		From:        from,
		To:          to,
		Timezone:    timezone,
	})
	if err != nil {
		return nil, err
	}
	resp.Available = true
	resp.From = row.From
	resp.To = row.To
	resp.Total = row.Total
	for _, pt := range row.Series {
		item := PgauditDailySeriesView{
			Date:     pt.Date,
			Count:    pt.Count,
			Host:     pt.Host,
			TargetID: pt.TargetID,
		}
		if pt.Approval != nil {
			item.Approval = &PgauditApprovalView{
				Status:    pt.Approval.Status,
				TicketID:  pt.Approval.TicketID,
				Notes:     pt.Approval.Notes,
				UpdatedAt: pt.Approval.UpdatedAt,
				UpdatedBy: pt.Approval.UpdatedBy,
			}
		}
		resp.Series = append(resp.Series, item)
	}
	for _, u := range row.PrivilegedUsers {
		resp.PrivilegedUsers = append(resp.PrivilegedUsers, PgauditUserCountView{
			User: u.UserName, Count: u.Count, DaysActive: u.DaysActive,
		})
	}
	for _, a := range row.RoleActions {
		resp.RoleActions = append(resp.RoleActions, PgauditActionCountView{Action: a.Action, Count: a.Count})
	}
	for _, u := range row.RoleUsers {
		resp.RoleUsers = append(resp.RoleUsers, PgauditUserCountView{
			User: u.UserName, Count: u.Count, DaysActive: u.DaysActive,
			GrantCount: u.GrantCount, AlterCount: u.AlterCount,
		})
	}
	for _, a := range row.SchemaActions {
		resp.SchemaActions = append(resp.SchemaActions, PgauditActionCountView{Action: a.Action, Count: a.Count})
	}
	for _, a := range row.PiiActions {
		resp.PiiActions = append(resp.PiiActions, PgauditActionCountView{Action: a.Action, Count: a.Count})
	}
	for _, u := range row.PiiUsers {
		resp.PiiUsers = append(resp.PiiUsers, PgauditUserCountView{
			User: u.UserName, Count: u.Count, DaysActive: u.DaysActive,
		})
	}
	detailsPage, detailsPageSize := normalizePgauditReportDetailsPage(f.DetailsPage, f.DetailsPageSize)
	if err := s.attachPgauditReportDetails(ctx, resp, f.Host, row.From, row.To, timezone, detailsPage, detailsPageSize); err != nil {
		return nil, err
	}
	return resp, nil
}

func normalizePgauditReportDetailsPage(page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 200
	}
	if pageSize > 200 {
		pageSize = 200
	}
	return page, pageSize
}

func (s *Service) attachPgauditReportDetails(ctx context.Context, resp *PgauditDailyReportResponse, host, from, to, timezone string, page, pageSize int) error {
	loc, err := pgauditdaily.LocationFor(timezone)
	if err != nil {
		return err
	}
	utcStart, utcEnd, _, _, err := pgauditdaily.ParseDateRange(from, to, loc)
	if err != nil {
		return err
	}
	resp.DetailsPage = page
	resp.DetailsPageSize = pageSize
	ef := reportstore.PgauditEventFilter{
		Host:        strings.TrimSpace(host),
		ReportClass: resp.ReportClass,
		From:        utcStart,
		ToExclusive: utcEnd,
		Sort:        "timestamp",
		Order:       "asc",
		Page:        page,
		PageSize:    pageSize,
	}
	total, err := s.Repo.CountPgauditEventsFiltered(ctx, ef)
	if err != nil {
		return err
	}
	resp.DetailsTotal = total
	rows, err := s.Repo.ListPgauditEvents(ctx, ef)
	if err != nil {
		return err
	}
	for _, row := range rows {
		ev, _ := reportstore.PgauditEventListRowToAPI(row)
		db := strings.TrimSpace(ev.Database)
		if ev.DatabaseUnavailable && db == "" {
			db = "—"
		}
		resp.Details = append(resp.Details, PgauditReportDetailItem{
			Timestamp:  formatRFC3339(ev.Timestamp),
			User:       strings.TrimSpace(ev.User),
			Action:     strings.TrimSpace(ev.Action),
			Database:   db,
			Object:     strings.TrimSpace(ev.Object),
			PiiColumns: strings.TrimSpace(ev.PiiColumns),
			Statement:  strings.TrimSpace(ev.Statement),
		})
	}
	resp.DetailsTruncated = total > len(resp.Details)
	return nil
}

// PutPgauditDailyApproval stores approval for one IST day + report class.
func (s *Service) PutPgauditDailyApproval(ctx context.Context, req PgauditDailyApprovalPutRequest) (*PgauditDailyApprovalPutResponse, error) {
	if err := s.requireRepo(); err != nil {
		return nil, err
	}
	targetID := strings.TrimSpace(req.TargetID)
	if targetID == "" {
		id, err := s.Repo.ResolveDailyApprovalTarget(ctx, req.Host, strings.TrimSpace(req.SummaryDate))
		if err != nil {
			return nil, err
		}
		targetID = id
	}
	now := time.Now().UTC().Format(time.RFC3339)
	row := reportstore.PgauditDailyApprovalRow{
		TargetID:    targetID,
		SummaryDate: strings.TrimSpace(req.SummaryDate),
		ReportClass: strings.TrimSpace(req.ReportClass),
		Status:      strings.TrimSpace(req.Status),
		TicketID:    strings.TrimSpace(req.TicketID),
		Notes:       strings.TrimSpace(req.Notes),
		UpdatedAt:   now,
		UpdatedBy:   strings.TrimSpace(req.UpdatedBy),
	}
	if err := s.Repo.PutPgauditDailyApproval(ctx, row); err != nil {
		return nil, err
	}
	return &PgauditDailyApprovalPutResponse{
		TargetID:    row.TargetID,
		SummaryDate: row.SummaryDate,
		ReportClass: row.ReportClass,
		Approval: PgauditApprovalView{
			Status:    row.Status,
			TicketID:  row.TicketID,
			Notes:     row.Notes,
			UpdatedAt: row.UpdatedAt,
			UpdatedBy: row.UpdatedBy,
		},
	}, nil
}

// PgauditDrillDown returns a documented psql template; main-server does not store events.
func (s *Service) PgauditDrillDown(ctx context.Context, reportClass, date string) (*PgauditDrillDownResponse, error) {
	date = strings.TrimSpace(date)
	timezone := pgauditdaily.DefaultTimezoneName
	if s != nil && s.Repo != nil {
		saved, err := s.pgauditTimezone(ctx)
		if err != nil {
			return nil, err
		}
		timezone = saved
	}
	loc, err := pgauditdaily.LocationFor(timezone)
	if err != nil {
		return nil, err
	}
	if _, err := pgauditdaily.ParseDate(date, loc); err != nil {
		return nil, err
	}
	rc := strings.TrimSpace(reportClass)
	switch rc {
	case pgaudit.ReportClassPrivileged, pgaudit.ReportClassRoleChange, pgaudit.ReportClassSchemaChange, pgaudit.ReportClassPiiAccess:
	default:
		return nil, fmt.Errorf("invalid report_class %q", reportClass)
	}
	_, utcEnd, fromDate, _, err := pgauditdaily.ParseDateRange(date, date, loc)
	if err != nil {
		return nil, err
	}
	start, _ := pgauditdaily.ParseDate(fromDate, loc)
	query := fmt.Sprintf(
		`-- Run on the monitored Postgres host (pgaudit.log_event). %s day %s (%s).
SELECT le.log_time, sess.user_name, det.command, sess.database_name, det.object_name, det.statement
FROM pgaudit.log_event le
JOIN pgaudit.session sess ON sess.session_id = le.session_id
LEFT JOIN pgaudit.audit_substatement_detail det ON det.log_event_id = le.id
WHERE le.log_time >= '%s' AND le.log_time < '%s'
ORDER BY le.log_time, le.session_id, le.session_line_num
LIMIT 200;`,
		timezone, fromDate, rc, start.UTC().Format(time.RFC3339), utcEnd.Format(time.RFC3339),
	)
	return &PgauditDrillDownResponse{
		Available:   false,
		Timezone:    timezone,
		ReportClass: rc,
		Date:        fromDate,
		Message:     "Event detail is not stored on main-server. Run this query on the database host, or use pgaudit_analyze tables.",
		Query:       query,
	}, nil
}
