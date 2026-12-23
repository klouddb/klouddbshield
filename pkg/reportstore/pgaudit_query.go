package reportstore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
)

// MaxPgauditReportDetailsLimit caps detail rows returned on GET /api/pgaudit/report.
const MaxPgauditReportDetailsLimit = 2000

// PgauditEventFilter controls server-side listing of stored events.
type PgauditEventFilter struct {
	Host        string
	User        string
	Action      string
	Database    string
	Object      string // substring match on object_name
	ReportClass string
	Search      string
	From        time.Time
	To          time.Time
	ToExclusive time.Time // when set, timestamp < ToExclusive (IST range end)
	Sort        string
	Order       string
	Page        int
	PageSize    int
}

// PgauditEventListRow is a stored event with optional approval metadata.
type PgauditEventListRow struct {
	PgauditEventRow
	ApprovalStatus    string
	ApprovalTicketID  string
	ApprovalNotes     string
	ApprovalUpdatedAt string
	ApprovalUpdatedBy string
}

const pgauditEventSelectCols = `
	e.id, e.event_id, e.target_id, e.host, e.timestamp, e.user_name, e.application_name,
	e.database_name, e.database_unavailable, e.session_id, e.statement_id, e.substatement_id,
	e.log_time, e.session_line_num, e.action, e.object_type, e.object_name, e.statement,
	e.report_class, e.activity_class, e.is_privileged, e.classifier_version,
	e.is_pii_access, e.pii_columns,
	e.postgres_major, e.pgaudit_version, e.synced_at,
	a.status, a.ticket_id, a.notes, a.updated_at, a.updated_by
`

func normalizePgauditPage(page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 50
	}
	if pageSize > 200 {
		pageSize = 200
	}
	return page, pageSize
}

func pgauditSortColumn(sort string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(sort)) {
	case "", "timestamp":
		return "e.timestamp", nil
	case "user":
		return "e.user_name", nil
	case "database":
		return "e.database_name", nil
	case "action":
		return "e.action", nil
	case "object":
		return "e.object_name", nil
	case "host":
		return "e.host", nil
	case "report_class":
		return "e.report_class", nil
	default:
		return "", fmt.Errorf("invalid sort column %q", sort)
	}
}

func buildPgauditEventWhere(f PgauditEventFilter) (string, []interface{}) {
	var parts []string
	var args []interface{}
	if h := strings.TrimSpace(f.Host); h != "" {
		parts = append(parts, "e.host = ?")
		args = append(args, h)
	}
	if u := strings.TrimSpace(f.User); u != "" {
		parts = append(parts, "e.user_name = ?")
		args = append(args, u)
	}
	if a := strings.TrimSpace(f.Action); a != "" {
		parts = append(parts, "e.action = ?")
		args = append(args, a)
	}
	if db := strings.TrimSpace(f.Database); db != "" {
		parts = append(parts, "e.database_name = ?")
		args = append(args, db)
	}
	if obj := strings.TrimSpace(f.Object); obj != "" {
		parts = append(parts, "e.object_name LIKE ?")
		args = append(args, "%"+obj+"%")
	}
	// The API still filters by report_class. Categories now overlap, so the
	// filter is translated onto the independent columns: privileged asks about
	// the user, the others ask about the statement.
	if rc := strings.TrimSpace(f.ReportClass); rc != "" {
		switch rc {
		case pgaudit.ReportClassPrivileged:
			parts = append(parts, "e.is_privileged = 1")
		case pgaudit.ReportClassPiiAccess:
			parts = append(parts, "e.is_pii_access = 1")
		case pgaudit.ReportClassSchemaChange, pgaudit.ReportClassRoleChange:
			parts = append(parts, "e.activity_class = ?")
			args = append(args, rc)
		default:
			parts = append(parts, "e.report_class = ?")
			args = append(args, rc)
		}
	}
	if !f.From.IsZero() {
		parts = append(parts, "e.timestamp >= ?")
		args = append(args, f.From.UTC().Format(time.RFC3339))
	}
	if !f.ToExclusive.IsZero() {
		parts = append(parts, "e.timestamp < ?")
		args = append(args, f.ToExclusive.UTC().Format(time.RFC3339))
	} else if !f.To.IsZero() {
		parts = append(parts, "e.timestamp <= ?")
		args = append(args, f.To.UTC().Format(time.RFC3339))
	}
	if s := strings.TrimSpace(f.Search); s != "" {
		parts = append(parts, `(
			e.user_name LIKE ? OR e.database_name LIKE ? OR e.object_name LIKE ? OR e.statement LIKE ?
		)`)
		pat := "%" + s + "%"
		args = append(args, pat, pat, pat, pat)
	}
	if len(parts) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(parts, " AND "), args
}

// ListPgauditEvents returns filtered, sorted, paginated events with approval metadata.
func ListPgauditEvents(ctx context.Context, db *sql.DB, f PgauditEventFilter) ([]PgauditEventListRow, error) {
	sortCol, err := pgauditSortColumn(f.Sort)
	if err != nil {
		return nil, err
	}
	order := "DESC"
	if strings.EqualFold(strings.TrimSpace(f.Order), "asc") {
		order = "ASC"
	}
	page, pageSize := normalizePgauditPage(f.Page, f.PageSize)
	offset := (page - 1) * pageSize

	where, args := buildPgauditEventWhere(f)
	query := `
		SELECT ` + pgauditEventSelectCols + `
		FROM pgaudit_events e
		LEFT JOIN pgaudit_approvals a ON e.event_id = a.event_id
	` + where + fmt.Sprintf(" ORDER BY %s %s LIMIT ? OFFSET ?", sortCol, order)
	args = append(args, pageSize, offset)

	rows, err := db.QueryContext(ctx, rebindQuery(db, query), args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []PgauditEventListRow
	for rows.Next() {
		var row PgauditEventListRow
		var approvalStatus, ticketID, notes, updatedAt, updatedBy sql.NullString
		if err := rows.Scan(
			&row.ID, &row.EventID, &row.TargetID, &row.Host, &row.Timestamp,
			&row.UserName, &row.ApplicationName, &row.DatabaseName, &row.DatabaseUnavailable,
			&row.SessionID, &row.StatementID, &row.SubstatementID,
			&row.LogTime, &row.SessionLineNum,
			&row.Action, &row.ObjectType, &row.ObjectName, &row.Statement,
			&row.ReportClass, &row.ActivityClass, &row.IsPrivileged, &row.ClassifierVersion,
			&row.IsPiiAccess, &row.PiiColumns,
			&row.PostgresMajor, &row.PgAuditVersion, &row.SyncedAt,
			&approvalStatus, &ticketID, &notes, &updatedAt, &updatedBy,
		); err != nil {
			return nil, err
		}
		if approvalStatus.Valid {
			row.ApprovalStatus = approvalStatus.String
		}
		if ticketID.Valid {
			row.ApprovalTicketID = ticketID.String
		}
		if notes.Valid {
			row.ApprovalNotes = notes.String
		}
		if updatedAt.Valid {
			row.ApprovalUpdatedAt = updatedAt.String
		}
		if updatedBy.Valid {
			row.ApprovalUpdatedBy = updatedBy.String
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// CountPgauditEventsFiltered returns total rows matching filter (ignores pagination).
func CountPgauditEventsFiltered(ctx context.Context, db *sql.DB, f PgauditEventFilter) (int, error) {
	where, args := buildPgauditEventWhere(f)
	query := `SELECT COUNT(*) FROM pgaudit_events e` + where
	var count int
	if err := db.QueryRowContext(ctx, rebindQuery(db, query), args...).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// GetPgauditEventByEventID returns one event row or nil when absent.
func GetPgauditEventByEventID(ctx context.Context, db *sql.DB, eventID string) (*PgauditEventListRow, error) {
	eventID = strings.TrimSpace(eventID)
	if eventID == "" {
		return nil, fmt.Errorf("event_id is required")
	}
	query := `
		SELECT ` + pgauditEventSelectCols + `
		FROM pgaudit_events e
		LEFT JOIN pgaudit_approvals a ON e.event_id = a.event_id
		WHERE e.event_id = ?
	`
	var row PgauditEventListRow
	var approvalStatus, ticketID, notes, updatedAt, updatedBy sql.NullString
	err := db.QueryRowContext(ctx, rebindQuery(db, query), eventID).Scan(
		&row.ID, &row.EventID, &row.TargetID, &row.Host, &row.Timestamp,
		&row.UserName, &row.ApplicationName, &row.DatabaseName, &row.DatabaseUnavailable,
		&row.SessionID, &row.StatementID, &row.SubstatementID,
		&row.LogTime, &row.SessionLineNum,
		&row.Action, &row.ObjectType, &row.ObjectName, &row.Statement,
		&row.ReportClass, &row.ActivityClass, &row.IsPrivileged, &row.ClassifierVersion,
		&row.IsPiiAccess, &row.PiiColumns,
		&row.PostgresMajor, &row.PgAuditVersion, &row.SyncedAt,
		&approvalStatus, &ticketID, &notes, &updatedAt, &updatedBy,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if approvalStatus.Valid {
		row.ApprovalStatus = approvalStatus.String
	}
	if ticketID.Valid {
		row.ApprovalTicketID = ticketID.String
	}
	if notes.Valid {
		row.ApprovalNotes = notes.String
	}
	if updatedAt.Valid {
		row.ApprovalUpdatedAt = updatedAt.String
	}
	if updatedBy.Valid {
		row.ApprovalUpdatedBy = updatedBy.String
	}
	return &row, nil
}

// ListPgauditSyncStates returns all stored sync state rows.
func ListPgauditSyncStates(ctx context.Context, db *sql.DB) ([]PgauditSyncStateRow, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT target_id, last_log_time, last_session_id, last_session_line_num,
			last_successful_collector_sync, last_collected_event_timestamp,
			collector_error_state, postgres_major, pgaudit_version, readiness_status,
			last_analyzed_log_time, last_source_audit_timestamp
		FROM pgaudit_sync_state
		ORDER BY target_id
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []PgauditSyncStateRow
	for rows.Next() {
		var state PgauditSyncStateRow
		if err := rows.Scan(
			&state.TargetID, &state.LastLogTime, &state.LastSessionID, &state.LastSessionLineNum,
			&state.LastSuccessfulCollectorSync, &state.LastCollectedEventTimestamp,
			&state.CollectorErrorState, &state.PostgresMajor, &state.PgAuditVersion, &state.ReadinessStatus,
			&state.LastAnalyzedLogTime, &state.LastSourceAuditTimestamp,
		); err != nil {
			return nil, err
		}
		out = append(out, state)
	}
	return out, rows.Err()
}

// PgauditCategoryCounts holds dashboard totals. Categories overlap: a
// superuser's CREATE TABLE counts in both Privileged and SchemaChange, so Total
// is COUNT(*) and is never the sum of the category fields.
type PgauditCategoryCounts struct {
	Total        int
	Privileged   int
	RoleChange   int
	SchemaChange int
	PiiAccess    int
}

// CountPgauditEventCategories returns overlapping category counts for a host,
// or for all hosts when host is empty. Optional fromDate/toDate (YYYY-MM-DD IST)
// limit totals to that inclusive range; empty dates sum all stored data.
func CountPgauditEventCategories(ctx context.Context, db *sql.DB, host, fromDate, toDate string) (PgauditCategoryCounts, error) {
	timezone, loc, err := savedPgauditTimezone(ctx, db)
	if err != nil {
		return PgauditCategoryCounts{}, err
	}
	useDaily, err := hasDailySummaries(ctx, db)
	if err != nil {
		return PgauditCategoryCounts{}, err
	}
	if useDaily && pgauditdaily.IsDefaultTimezone(timezone) {
		return CountPgauditCategoriesFromDaily(ctx, db, host, fromDate, toDate)
	}
	query := `
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN is_privileged = 1 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN activity_class = ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN activity_class = ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN is_pii_access = 1 THEN 1 ELSE 0 END), 0)
		FROM pgaudit_events
	`
	args := []interface{}{pgaudit.ActivityClassRoleChange, pgaudit.ActivityClassSchemaChange}
	var parts []string
	if !pgauditdaily.IsDefaultTimezone(timezone) {
		query = `
		SELECT
			COALESCE(SUM(CASE WHEN is_privileged = 1 OR activity_class = ? OR activity_class = ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN is_privileged = 1 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN activity_class = ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN activity_class = ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN is_pii_access = 1 THEN 1 ELSE 0 END), 0)
		FROM pgaudit_events
	`
		args = []interface{}{
			pgaudit.ActivityClassRoleChange, pgaudit.ActivityClassSchemaChange,
			pgaudit.ActivityClassRoleChange, pgaudit.ActivityClassSchemaChange,
		}
	}
	if h := strings.TrimSpace(host); h != "" {
		parts = append(parts, "host = ?")
		args = append(args, h)
	}
	if fromDate != "" && toDate != "" {
		utcStart, utcEnd, _, _, err := pgauditdaily.ParseDateRange(fromDate, toDate, loc)
		if err != nil {
			return PgauditCategoryCounts{}, err
		}
		parts = append(parts, "timestamp >= ?", "timestamp < ?")
		args = append(args, utcStart.UTC().Format(time.RFC3339), utcEnd.UTC().Format(time.RFC3339))
	}
	if len(parts) > 0 {
		query += ` WHERE ` + strings.Join(parts, " AND ")
	}

	var out PgauditCategoryCounts
	err = db.QueryRowContext(ctx, rebindQuery(db, query), args...).Scan(
		&out.Total, &out.Privileged, &out.RoleChange, &out.SchemaChange, &out.PiiAccess,
	)
	if err != nil {
		return PgauditCategoryCounts{}, err
	}
	return out, nil
}

// PgauditConfigured reports whether any sync state or events exist.
func PgauditConfigured(ctx context.Context, db *sql.DB) (bool, error) {
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pgaudit_sync_state`).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	useDaily, err := hasDailySummaries(ctx, db)
	if err != nil {
		return false, err
	}
	if useDaily {
		return true, nil
	}
	total, err := CountPgauditEvents(ctx, db)
	if err != nil {
		return false, err
	}
	return total > 0, nil
}

// PgauditEventListRowToAPI maps a list row to canonical model plus approval fields.
func PgauditEventListRowToAPI(row PgauditEventListRow) (pgaudit.PgauditEvent, *PgauditApprovalRow) {
	ev := PgauditEventToModel(row.PgauditEventRow)
	if strings.TrimSpace(row.ApprovalStatus) == "" {
		return ev, nil
	}
	return ev, &PgauditApprovalRow{
		EventID:   row.EventID,
		Status:    row.ApprovalStatus,
		TicketID:  row.ApprovalTicketID,
		Notes:     row.ApprovalNotes,
		UpdatedAt: row.ApprovalUpdatedAt,
		UpdatedBy: row.ApprovalUpdatedBy,
	}
}
