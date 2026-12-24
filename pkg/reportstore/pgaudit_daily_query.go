package reportstore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
)

// PgauditDailyReportFilter selects a date range report for one scenario.
type PgauditDailyReportFilter struct {
	Host        string
	ReportClass string
	From        string
	To          string
	Timezone    string
}

// PgauditDailySeriesPoint is one IST day in the report strip.
type PgauditDailySeriesPoint struct {
	Date     string
	Count    int
	Host     string
	TargetID string
	Approval *PgauditDailyApprovalRow
}

// PgauditUserCountRow is a merged user total for a report class.
type PgauditUserCountRow struct {
	UserName   string
	Count      int
	DaysActive int
	GrantCount int
	AlterCount int
}

// PgauditActionCountRow is a merged action total for a report class.
type PgauditActionCountRow struct {
	Action string
	Count  int
}

// PgauditDailyReport is the dashboard payload for one scenario tab.
type PgauditDailyReport struct {
	Timezone        string
	ReportClass     string
	From            string
	To              string
	Total           int
	Series          []PgauditDailySeriesPoint
	PrivilegedUsers []PgauditUserCountRow
	RoleActions     []PgauditActionCountRow
	RoleUsers       []PgauditUserCountRow
	SchemaActions   []PgauditActionCountRow
	PiiActions      []PgauditActionCountRow
	PiiUsers        []PgauditUserCountRow
}

// QueryPgauditDailyReport merges daily counts for FROM–TO (zero-filled days).
// Default timezone keeps the stored IST rollups. Any other saved timezone
// regroups the same report from stored event timestamps.
func QueryPgauditDailyReport(ctx context.Context, db *sql.DB, f PgauditDailyReportFilter) (*PgauditDailyReport, error) {
	rc := strings.TrimSpace(f.ReportClass)
	switch rc {
	case pgaudit.ReportClassPrivileged, pgaudit.ReportClassRoleChange, pgaudit.ReportClassSchemaChange, pgaudit.ReportClassPiiAccess:
	default:
		return nil, fmt.Errorf("invalid report_class %q", f.ReportClass)
	}
	timezone, loc, err := resolveReportTimezone(ctx, db, f.Timezone)
	if err != nil {
		return nil, err
	}
	if !pgauditdaily.IsDefaultTimezone(timezone) {
		return queryPgauditDailyReportFromEvents(ctx, db, f, rc, timezone, loc)
	}
	_, _, fromDate, toDate, err := pgauditdaily.ParseDateRange(f.From, f.To, loc)
	if err != nil {
		return nil, err
	}
	days, err := pgauditdaily.IterateDates(fromDate, toDate, loc)
	if err != nil {
		return nil, err
	}

	host := strings.TrimSpace(f.Host)
	dayRows, err := loadDailySummaries(ctx, db, host, fromDate, toDate)
	if err != nil {
		return nil, err
	}
	approvals, err := loadDailyApprovals(ctx, db, rc, fromDate, toDate)
	if err != nil {
		return nil, err
	}

	out := &PgauditDailyReport{
		Timezone:    timezone,
		ReportClass: rc,
		From:        fromDate,
		To:          toDate,
		Series:      make([]PgauditDailySeriesPoint, 0, len(days)),
	}
	for _, date := range days {
		row := dayRows[date]
		pt := PgauditDailySeriesPoint{
			Date:     date,
			Count:    countForClass(row, rc),
			Host:     row.Host,
			TargetID: row.TargetID,
		}
		if ap := approvals[date]; ap != nil {
			pt.Approval = ap
		}
		out.Total += pt.Count
		out.Series = append(out.Series, pt)
	}

	switch rc {
	case pgaudit.ReportClassPrivileged:
		out.PrivilegedUsers, err = loadMergedUsers(ctx, db, host, rc, fromDate, toDate)
	case pgaudit.ReportClassRoleChange:
		out.RoleActions, err = loadMergedActions(ctx, db, host, rc, fromDate, toDate, pgauditdaily.RoleReportActions)
		if err != nil {
			return nil, err
		}
		out.RoleUsers, err = loadMergedRoleUsers(ctx, db, host, fromDate, toDate)
	case pgaudit.ReportClassSchemaChange:
		out.SchemaActions, err = loadMergedActions(ctx, db, host, rc, fromDate, toDate, pgauditdaily.SchemaReportActions)
	case pgaudit.ReportClassPiiAccess:
		out.PiiUsers, err = loadMergedUsers(ctx, db, host, rc, fromDate, toDate)
		if err != nil {
			return nil, err
		}
		out.PiiActions, err = loadMergedActions(ctx, db, host, rc, fromDate, toDate, pgauditdaily.PiiReportActions)
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

type dailySummaryLookup struct {
	TargetID          string
	Host              string
	PrivilegedCount   int
	RoleChangeCount   int
	SchemaChangeCount int
	PiiAccessCount    int
	EventCount        int
}

func countForClass(row dailySummaryLookup, reportClass string) int {
	switch reportClass {
	case pgaudit.ReportClassPrivileged:
		return row.PrivilegedCount
	case pgaudit.ReportClassRoleChange:
		return row.RoleChangeCount
	case pgaudit.ReportClassSchemaChange:
		return row.SchemaChangeCount
	case pgaudit.ReportClassPiiAccess:
		return row.PiiAccessCount
	default:
		return row.EventCount
	}
}

func loadDailySummaries(ctx context.Context, db *sql.DB, host, fromDate, toDate string) (map[string]dailySummaryLookup, error) {
	query := `
		SELECT target_id, host, summary_date, event_count, privileged_count, role_change_count, schema_change_count, pii_access_count
		FROM pgaudit_daily_summaries
		WHERE summary_date >= ? AND summary_date <= ?`
	args := []interface{}{fromDate, toDate}
	if host != "" {
		query += ` AND host = ?`
		args = append(args, host)
	}
	rows, err := db.QueryContext(ctx, rebindQuery(db, query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]dailySummaryLookup{}
	for rows.Next() {
		var date string
		var row dailySummaryLookup
		if err := rows.Scan(&row.TargetID, &row.Host, &date, &row.EventCount, &row.PrivilegedCount, &row.RoleChangeCount, &row.SchemaChangeCount, &row.PiiAccessCount); err != nil {
			return nil, err
		}
		prev := out[date]
		prev.TargetID = firstNonEmpty(prev.TargetID, row.TargetID)
		prev.Host = firstNonEmpty(prev.Host, row.Host)
		prev.EventCount += row.EventCount
		prev.PrivilegedCount += row.PrivilegedCount
		prev.RoleChangeCount += row.RoleChangeCount
		prev.SchemaChangeCount += row.SchemaChangeCount
		prev.PiiAccessCount += row.PiiAccessCount
		out[date] = prev
	}
	return out, rows.Err()
}

func loadMergedUsers(ctx context.Context, db *sql.DB, host, reportClass, fromDate, toDate string) ([]PgauditUserCountRow, error) {
	query := `
		SELECT u.user_name, SUM(u.count), COUNT(DISTINCT u.summary_date)
		FROM pgaudit_daily_user_counts u
		JOIN pgaudit_daily_summaries s ON s.target_id = u.target_id AND s.summary_date = u.summary_date
		WHERE u.report_class = ? AND u.summary_date >= ? AND u.summary_date <= ?`
	args := []interface{}{reportClass, fromDate, toDate}
	if host != "" {
		query += ` AND s.host = ?`
		args = append(args, host)
	}
	query += ` GROUP BY u.user_name ORDER BY SUM(u.count) DESC, u.user_name`
	rows, err := db.QueryContext(ctx, rebindQuery(db, query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PgauditUserCountRow
	for rows.Next() {
		var row PgauditUserCountRow
		if err := rows.Scan(&row.UserName, &row.Count, &row.DaysActive); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func loadMergedActions(ctx context.Context, db *sql.DB, host, reportClass, fromDate, toDate string, allow []string) ([]PgauditActionCountRow, error) {
	query := `
		SELECT a.action, SUM(a.count)
		FROM pgaudit_daily_action_counts a
		JOIN pgaudit_daily_summaries s ON s.target_id = a.target_id AND s.summary_date = a.summary_date
		WHERE a.report_class = ? AND a.summary_date >= ? AND a.summary_date <= ?`
	args := []interface{}{reportClass, fromDate, toDate}
	if host != "" {
		query += ` AND s.host = ?`
		args = append(args, host)
	}
	query += ` GROUP BY a.action`
	rows, err := db.QueryContext(ctx, rebindQuery(db, query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	got := map[string]int{}
	for rows.Next() {
		var action string
		var n int
		if err := rows.Scan(&action, &n); err != nil {
			return nil, err
		}
		got[action] += n
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]PgauditActionCountRow, 0, len(allow))
	for _, name := range allow {
		out = append(out, PgauditActionCountRow{Action: name, Count: got[name]})
	}
	return out, nil
}

func loadMergedRoleUsers(ctx context.Context, db *sql.DB, host, fromDate, toDate string) ([]PgauditUserCountRow, error) {
	users, err := loadMergedUsers(ctx, db, host, pgaudit.ReportClassRoleChange, fromDate, toDate)
	if err != nil {
		return nil, err
	}
	grantByUser, err := loadUserActionCounts(ctx, db, host, pgaudit.ReportClassRoleChange, "GRANT", fromDate, toDate)
	if err != nil {
		return nil, err
	}
	alterByUser, err := loadUserActionCounts(ctx, db, host, pgaudit.ReportClassRoleChange, "ALTER ROLE", fromDate, toDate)
	if err != nil {
		return nil, err
	}
	for i := range users {
		users[i].GrantCount = grantByUser[users[i].UserName]
		users[i].AlterCount = alterByUser[users[i].UserName]
	}
	return users, nil
}

func loadUserActionCounts(ctx context.Context, db *sql.DB, host, reportClass, action, fromDate, toDate string) (map[string]int, error) {
	query := `
		SELECT u.user_name, SUM(u.count)
		FROM pgaudit_daily_user_counts u
		JOIN pgaudit_daily_summaries s ON s.target_id = u.target_id AND s.summary_date = u.summary_date
		WHERE u.report_class = ? AND u.action = ? AND u.summary_date >= ? AND u.summary_date <= ?`
	args := []interface{}{reportClass, action, fromDate, toDate}
	if host != "" {
		query += ` AND s.host = ?`
		args = append(args, host)
	}
	query += ` GROUP BY u.user_name`
	rows, err := db.QueryContext(ctx, rebindQuery(db, query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var user string
		var n int
		if err := rows.Scan(&user, &n); err != nil {
			return nil, err
		}
		out[user] = n
	}
	return out, rows.Err()
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

// CountPgauditCategoriesFromDaily sums daily summary columns for a host (or all).
// When fromDate and toDate are both non-empty, only summary_date in [fromDate, toDate] (inclusive IST) is counted.
func CountPgauditCategoriesFromDaily(ctx context.Context, db *sql.DB, host, fromDate, toDate string) (PgauditCategoryCounts, error) {
	query := `
		SELECT
			COALESCE(SUM(event_count), 0),
			COALESCE(SUM(privileged_count), 0),
			COALESCE(SUM(role_change_count), 0),
			COALESCE(SUM(schema_change_count), 0),
			COALESCE(SUM(pii_access_count), 0)
		FROM pgaudit_daily_summaries`
	var args []interface{}
	where := false
	if fromDate != "" && toDate != "" {
		query += ` WHERE summary_date >= ? AND summary_date <= ?`
		args = append(args, fromDate, toDate)
		where = true
	}
	if h := strings.TrimSpace(host); h != "" {
		if where {
			query += ` AND host = ?`
		} else {
			query += ` WHERE host = ?`
		}
		args = append(args, h)
	}
	var out PgauditCategoryCounts
	err := db.QueryRowContext(ctx, rebindQuery(db, query), args...).Scan(
		&out.Total, &out.Privileged, &out.RoleChange, &out.SchemaChange, &out.PiiAccess,
	)
	return out, err
}

func hasDailySummaries(ctx context.Context, db *sql.DB) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pgaudit_daily_summaries`).Scan(&n)
	return n > 0, err
}
