package reportstore

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
)

type timezoneEventRow struct {
	TargetID      string
	Host          string
	Timestamp     time.Time
	UserName      string
	Action        string
	Statement     string
	ActivityClass string
	IsPrivileged  bool
	IsPiiAccess   bool
}

func queryPgauditDailyReportFromEvents(ctx context.Context, db *sql.DB, f PgauditDailyReportFilter, reportClass, timezone string, loc *time.Location) (*PgauditDailyReport, error) {
	_, _, fromDate, toDate, err := pgauditdaily.ParseDateRange(f.From, f.To, loc)
	if err != nil {
		return nil, err
	}
	days, err := pgauditdaily.IterateDates(fromDate, toDate, loc)
	if err != nil {
		return nil, err
	}
	utcStart, utcEnd, _, _, err := pgauditdaily.ParseDateRange(fromDate, toDate, loc)
	if err != nil {
		return nil, err
	}

	host := strings.TrimSpace(f.Host)
	events, err := loadTimezoneEvents(ctx, db, host, utcStart, utcEnd)
	if err != nil {
		return nil, err
	}
	approvals, err := loadDailyApprovals(ctx, db, reportClass, fromDate, toDate)
	if err != nil {
		return nil, err
	}

	dayCounts := map[string]int{}
	dayHost := map[string]string{}
	dayTarget := map[string]string{}
	actionCounts := map[string]int{}
	userTotals := map[string]int{}
	userDays := map[string]map[string]bool{}
	userGrant := map[string]int{}
	userAlter := map[string]int{}
	dayUserTotals := map[string]map[string]int{}

	for _, ev := range events {
		date := pgauditdaily.SummaryDate(ev.Timestamp, loc)
		if date == "" {
			continue
		}
		classes := eventReportClasses(ev)
		if !containsString(classes, reportClass) {
			continue
		}
		dayCounts[date]++
		if dayHost[date] == "" {
			dayHost[date] = ev.Host
		}
		if dayTarget[date] == "" {
			dayTarget[date] = ev.TargetID
		}
		action := timezoneActionForClass(reportClass, ev.Action, ev.Statement)
		if action != "" {
			actionCounts[action]++
		}
		user := strings.TrimSpace(ev.UserName)
		if user == "" {
			user = "(unknown)"
		}
		if dayUserTotals[date] == nil {
			dayUserTotals[date] = map[string]int{}
		}
		dayUserTotals[date][user]++
	}

	for date, users := range dayUserTotals {
		kept := capDayUsers(users, pgauditdaily.MaxUsersPerDay)
		for user, count := range kept {
			userTotals[user] += count
			if userDays[user] == nil {
				userDays[user] = map[string]bool{}
			}
			userDays[user][date] = true
		}
	}

	if reportClass == pgaudit.ReportClassRoleChange {
		for _, ev := range events {
			date := pgauditdaily.SummaryDate(ev.Timestamp, loc)
			if date == "" || !containsString(eventReportClasses(ev), reportClass) {
				continue
			}
			user := strings.TrimSpace(ev.UserName)
			if user == "" {
				user = "(unknown)"
			}
			if _, ok := userTotals[user]; !ok {
				continue
			}
			switch pgauditdaily.NormalizeRoleAction(ev.Action, ev.Statement) {
			case "GRANT":
				userGrant[user]++
			case "ALTER ROLE":
				userAlter[user]++
			}
		}
	}

	out := &PgauditDailyReport{
		Timezone:    timezone,
		ReportClass: reportClass,
		From:        fromDate,
		To:          toDate,
		Series:      make([]PgauditDailySeriesPoint, 0, len(days)),
	}
	for _, date := range days {
		pt := PgauditDailySeriesPoint{
			Date:     date,
			Count:    dayCounts[date],
			Host:     dayHost[date],
			TargetID: dayTarget[date],
		}
		if ap := approvals[date]; ap != nil {
			pt.Approval = ap
		}
		out.Total += pt.Count
		out.Series = append(out.Series, pt)
	}

	users := mergedUserRows(userTotals, userDays, userGrant, userAlter)
	switch reportClass {
	case pgaudit.ReportClassPrivileged:
		out.PrivilegedUsers = users
	case pgaudit.ReportClassRoleChange:
		out.RoleActions = allowlistedActions(actionCounts, pgauditdaily.RoleReportActions)
		out.RoleUsers = users
	case pgaudit.ReportClassSchemaChange:
		out.SchemaActions = allowlistedActions(actionCounts, pgauditdaily.SchemaReportActions)
	case pgaudit.ReportClassPiiAccess:
		out.PiiUsers = users
		out.PiiActions = allowlistedActions(actionCounts, pgauditdaily.PiiReportActions)
	}
	return out, nil
}

func loadTimezoneEvents(ctx context.Context, db *sql.DB, host string, utcStart, utcEnd time.Time) ([]timezoneEventRow, error) {
	query := `
		SELECT target_id, host, timestamp, user_name, action, statement, activity_class, is_privileged, is_pii_access
		FROM pgaudit_events
		WHERE timestamp >= ? AND timestamp < ?`
	args := []interface{}{utcStart.UTC().Format(time.RFC3339), utcEnd.UTC().Format(time.RFC3339)}
	if host != "" {
		query += ` AND host = ?`
		args = append(args, host)
	}
	rows, err := db.QueryContext(ctx, rebindQuery(db, query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []timezoneEventRow
	for rows.Next() {
		var row timezoneEventRow
		var ts string
		var privileged, pii int
		if err := rows.Scan(&row.TargetID, &row.Host, &ts, &row.UserName, &row.Action, &row.Statement, &row.ActivityClass, &privileged, &pii); err != nil {
			return nil, err
		}
		parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(ts))
		if err != nil {
			parsed, err = time.Parse(time.RFC3339Nano, strings.TrimSpace(ts))
			if err != nil {
				return nil, fmt.Errorf("invalid event timestamp %q", ts)
			}
		}
		row.Timestamp = parsed.UTC()
		row.IsPrivileged = privileged == 1
		row.IsPiiAccess = pii == 1
		out = append(out, row)
	}
	return out, rows.Err()
}

func eventReportClasses(ev timezoneEventRow) []string {
	model := pgaudit.PgauditEvent{
		Action:        ev.Action,
		Statement:     ev.Statement,
		ActivityClass: ev.ActivityClass,
		IsPrivileged:  ev.IsPrivileged,
		IsPiiAccess:   ev.IsPiiAccess,
	}
	activity, privileged := analyze.DeriveStoredClassification(model)
	var out []string
	if privileged {
		out = append(out, pgaudit.ReportClassPrivileged)
	}
	switch activity {
	case pgaudit.ActivityClassRoleChange:
		out = append(out, pgaudit.ReportClassRoleChange)
	case pgaudit.ActivityClassSchemaChange:
		out = append(out, pgaudit.ReportClassSchemaChange)
	}
	if ev.IsPiiAccess {
		out = append(out, pgaudit.ReportClassPiiAccess)
	}
	return out
}

func timezoneActionForClass(reportClass, action, statement string) string {
	switch reportClass {
	case pgaudit.ReportClassRoleChange:
		return pgauditdaily.NormalizeRoleAction(action, statement)
	case pgaudit.ReportClassSchemaChange:
		return pgauditdaily.NormalizeSchemaAction(action, statement)
	case pgaudit.ReportClassPrivileged:
		return pgauditdaily.NormalizePrivilegedAction(action, statement)
	case pgaudit.ReportClassPiiAccess:
		return pgauditdaily.NormalizePiiAction(action, statement)
	default:
		return ""
	}
}

func capDayUsers(users map[string]int, maxPerDay int) map[string]int {
	if maxPerDay <= 0 || len(users) <= maxPerDay {
		return users
	}
	type pair struct {
		user  string
		count int
	}
	list := make([]pair, 0, len(users))
	for user, count := range users {
		list = append(list, pair{user: user, count: count})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].count != list[j].count {
			return list[i].count > list[j].count
		}
		return list[i].user < list[j].user
	})
	out := map[string]int{}
	for _, item := range list[:maxPerDay] {
		out[item.user] = item.count
	}
	return out
}

func mergedUserRows(totals map[string]int, days map[string]map[string]bool, grant, alter map[string]int) []PgauditUserCountRow {
	out := make([]PgauditUserCountRow, 0, len(totals))
	for user, count := range totals {
		out = append(out, PgauditUserCountRow{
			UserName:   user,
			Count:      count,
			DaysActive: len(days[user]),
			GrantCount: grant[user],
			AlterCount: alter[user],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].UserName < out[j].UserName
	})
	return out
}

func allowlistedActions(got map[string]int, allow []string) []PgauditActionCountRow {
	out := make([]PgauditActionCountRow, 0, len(allow))
	for _, name := range allow {
		out = append(out, PgauditActionCountRow{Action: name, Count: got[name]})
	}
	return out
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
