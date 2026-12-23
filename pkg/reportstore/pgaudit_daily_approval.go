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

// PgauditDailyApprovalRow is approval metadata for one IST day + report class.
type PgauditDailyApprovalRow struct {
	TargetID    string
	SummaryDate string
	ReportClass string
	Status      string
	TicketID    string
	Notes       string
	UpdatedAt   string
	UpdatedBy   string
}

// PutPgauditDailyApproval upserts a daily approval after validating the day exists.
func PutPgauditDailyApproval(ctx context.Context, db *sql.DB, row PgauditDailyApprovalRow) error {
	row.TargetID = strings.TrimSpace(row.TargetID)
	row.SummaryDate = strings.TrimSpace(row.SummaryDate)
	row.ReportClass = strings.TrimSpace(row.ReportClass)
	if row.TargetID == "" || row.SummaryDate == "" {
		return fmt.Errorf("target_id and summary_date are required")
	}
	if _, err := pgauditdaily.ParseDate(row.SummaryDate, pgauditdaily.Location()); err != nil {
		return err
	}
	switch row.ReportClass {
	case pgaudit.ReportClassPrivileged, pgaudit.ReportClassRoleChange, pgaudit.ReportClassSchemaChange:
	default:
		return fmt.Errorf("invalid report_class %q", row.ReportClass)
	}
	switch strings.TrimSpace(row.Status) {
	case pgaudit.ApprovalStatusApproved, pgaudit.ApprovalStatusPending, pgaudit.ApprovalStatusNotRequired:
	default:
		return fmt.Errorf("invalid approval status %q", row.Status)
	}
	_, err := db.ExecContext(ctx, rebindQuery(db, `
		INSERT INTO pgaudit_daily_approvals (
			target_id, summary_date, report_class, status, ticket_id, notes, updated_at, updated_by
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(target_id, summary_date, report_class) DO UPDATE SET
			status = excluded.status,
			ticket_id = excluded.ticket_id,
			notes = excluded.notes,
			updated_at = excluded.updated_at,
			updated_by = excluded.updated_by
	`), row.TargetID, row.SummaryDate, row.ReportClass, row.Status, row.TicketID, row.Notes, row.UpdatedAt, row.UpdatedBy)
	return err
}

func loadDailyApprovals(ctx context.Context, db *sql.DB, reportClass, fromDate, toDate string) (map[string]*PgauditDailyApprovalRow, error) {
	rows, err := db.QueryContext(ctx, rebindQuery(db, `
		SELECT target_id, summary_date, report_class, status, ticket_id, notes, updated_at, updated_by
		FROM pgaudit_daily_approvals
		WHERE report_class = ? AND summary_date >= ? AND summary_date <= ?
	`), reportClass, fromDate, toDate)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]*PgauditDailyApprovalRow{}
	for rows.Next() {
		var row PgauditDailyApprovalRow
		if err := rows.Scan(&row.TargetID, &row.SummaryDate, &row.ReportClass, &row.Status, &row.TicketID, &row.Notes, &row.UpdatedAt, &row.UpdatedBy); err != nil {
			return nil, err
		}
		cp := row
		out[row.SummaryDate] = &cp
	}
	return out, rows.Err()
}

// ResolveDailyApprovalTarget picks a target_id for a host/date when omitted.
func ResolveDailyApprovalTarget(ctx context.Context, db *sql.DB, host, summaryDate string) (string, error) {
	timezone, loc, err := savedPgauditTimezone(ctx, db)
	if err != nil {
		return "", err
	}
	var id string
	if pgauditdaily.IsDefaultTimezone(timezone) {
		query := `SELECT target_id FROM pgaudit_daily_summaries WHERE summary_date = ?`
		args := []interface{}{summaryDate}
		if h := strings.TrimSpace(host); h != "" {
			query += ` AND host = ?`
			args = append(args, h)
		}
		query += ` LIMIT 1`
		err = db.QueryRowContext(ctx, rebindQuery(db, query), args...).Scan(&id)
	} else {
		utcStart, utcEnd, _, _, rangeErr := pgauditdaily.ParseDateRange(summaryDate, summaryDate, loc)
		if rangeErr != nil {
			return "", rangeErr
		}
		query := `SELECT target_id FROM pgaudit_events WHERE timestamp >= ? AND timestamp < ?`
		args := []interface{}{utcStart.UTC().Format(time.RFC3339), utcEnd.UTC().Format(time.RFC3339)}
		if h := strings.TrimSpace(host); h != "" {
			query += ` AND host = ?`
			args = append(args, h)
		}
		query += ` LIMIT 1`
		err = db.QueryRowContext(ctx, rebindQuery(db, query), args...).Scan(&id)
	}
	if err == sql.ErrNoRows {
		// Allow approval on zero-count days using any known target.
		err = db.QueryRowContext(ctx, `SELECT target_id FROM pgaudit_sync_state LIMIT 1`).Scan(&id)
	}
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("no pgaudit target found")
	}
	return id, err
}
