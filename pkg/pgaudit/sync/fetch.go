package sync

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
)

const lockedEventsSQL = `
SELECT
	le.log_time,
	le.session_id,
	le.session_line_num,
	%s AS log_database,
	le.message,
	s.user_name,
	s.application_name,
	stmt.statement_id,
	sub.substatement_id,
	sub.substatement,
	d.class,
	d.command,
	d.object_type,
	d.object_name
FROM pgaudit.audit_substatement_detail d
JOIN pgaudit.log_event le
	ON d.session_id = le.session_id AND d.session_line_num = le.session_line_num
JOIN pgaudit.session s
	ON le.session_id = s.session_id
JOIN pgaudit.audit_substatement sub
	ON d.session_id = sub.session_id
	AND d.statement_id = sub.statement_id
	AND d.substatement_id = sub.substatement_id
JOIN pgaudit.audit_statement stmt
	ON sub.session_id = stmt.session_id
	AND sub.statement_id = stmt.statement_id
WHERE (
	le.log_time > $1::timestamptz
	OR (le.log_time = $1::timestamptz AND le.session_id > $2)
	OR (le.log_time = $1::timestamptz AND le.session_id = $2 AND le.session_line_num > $3)
)
ORDER BY le.log_time, le.session_id, le.session_line_num
LIMIT $4
`

const joinedRowsAfterCursorSQL = `
SELECT EXISTS (
	SELECT 1
	FROM pgaudit.audit_substatement_detail d
	JOIN pgaudit.log_event le
		ON d.session_id = le.session_id AND d.session_line_num = le.session_line_num
	JOIN pgaudit.session s
		ON le.session_id = s.session_id
	JOIN pgaudit.audit_substatement sub
		ON d.session_id = sub.session_id
		AND d.statement_id = sub.statement_id
		AND d.substatement_id = sub.substatement_id
	JOIN pgaudit.audit_statement stmt
		ON sub.session_id = stmt.session_id
		AND sub.statement_id = stmt.statement_id
	WHERE (
		le.log_time > $1::timestamptz
		OR (le.log_time = $1::timestamptz AND le.session_id > $2)
		OR (le.log_time = $1::timestamptz AND le.session_id = $2 AND le.session_line_num > $3)
	)
)
`

const logEventDatabaseColumnSQL = `
SELECT EXISTS (
	SELECT 1 FROM information_schema.columns
	WHERE table_schema = 'pgaudit'
	  AND table_name = 'log_event'
	  AND column_name = 'database_name'
)
`

// RawAuditRow is one row from the locked pgaudit_analyze join query.
type RawAuditRow struct {
	LogTime         time.Time
	SessionID       string
	SessionLineNum  int64
	LogDatabase     sql.NullString
	Message         sql.NullString
	UserName        string
	ApplicationName sql.NullString
	StatementID     int64
	SubstatementID  int64
	Statement       sql.NullString
	Class           sql.NullString
	Command         sql.NullString
	ObjectType      sql.NullString
	ObjectName      sql.NullString
}

// FetchInput configures a composite-cursor fetch from pgaudit_analyze tables.
type FetchInput struct {
	Cursor             CompositeCursor
	Limit              int
	ConfiguredDatabase string
	TargetID           string
	Host               string
	PostgresMajor      int
	PgAuditVersion     string
	Privileged         analyze.PrivilegedContext
	HasDatabaseNameCol *bool
}

// FetchAuditRows queries pgaudit_analyze tables using the locked composite cursor.
func FetchAuditRows(ctx context.Context, db *sql.DB, in FetchInput) ([]RawAuditRow, error) {
	if db == nil {
		return nil, fmt.Errorf("database is required")
	}
	if in.Limit <= 0 {
		in.Limit = 500
	}

	hasCol, err := detectLogEventDatabaseColumn(ctx, db, in.HasDatabaseNameCol)
	if err != nil {
		return nil, err
	}
	dbExpr := "NULL::text"
	if hasCol {
		dbExpr = "le.database_name"
	}
	query := fmt.Sprintf(lockedEventsSQL, dbExpr)

	rows, err := db.QueryContext(ctx, query,
		CursorBindLogTime(in.Cursor.LogTime),
		in.Cursor.SessionID,
		in.Cursor.SessionLineNum,
		in.Limit,
	)
	if err != nil {
		return nil, fmt.Errorf("fetch audit rows: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []RawAuditRow
	for rows.Next() {
		var row RawAuditRow
		if err := rows.Scan(
			&row.LogTime,
			&row.SessionID,
			&row.SessionLineNum,
			&row.LogDatabase,
			&row.Message,
			&row.UserName,
			&row.ApplicationName,
			&row.StatementID,
			&row.SubstatementID,
			&row.Statement,
			&row.Class,
			&row.Command,
			&row.ObjectType,
			&row.ObjectName,
		); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// HasJoinedRowsAfterCursor reports whether the analyzer still has joined audit
// rows strictly after the composite cursor (same joins as FetchAuditRows).
func HasJoinedRowsAfterCursor(ctx context.Context, db *sql.DB, cursor CompositeCursor) (bool, error) {
	if db == nil {
		return false, fmt.Errorf("database is required")
	}
	var exists bool
	err := db.QueryRowContext(ctx, joinedRowsAfterCursorSQL,
		CursorBindLogTime(cursor.LogTime),
		cursor.SessionID,
		cursor.SessionLineNum,
	).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("probe rows after cursor: %w", err)
	}
	return exists, nil
}

// NormalizeRows converts raw analyzer rows into canonical PgauditEvent values.
func NormalizeRows(rows []RawAuditRow, in FetchInput) []pgaudit.PgauditEvent {
	out := make([]pgaudit.PgauditEvent, 0, len(rows))
	for _, row := range rows {
		ev := normalizeRow(row, in)
		analyze.ClassifyAndApply(&ev, in.Privileged)
		out = append(out, ev)
	}
	return out
}

func normalizeRow(row RawAuditRow, in FetchInput) pgaudit.PgauditEvent {
	logTime := row.LogTime.UTC()
	logDB := ""
	if row.LogDatabase.Valid {
		logDB = strings.TrimSpace(row.LogDatabase.String)
	}
	if logDB == "" && row.Message.Valid {
		logDB = ParseDatabaseFromMessage(row.Message.String)
	}
	res := analyze.ResolveDatabase(analyze.DatabaseResolverInput{
		LogSourceDatabase:  logDB,
		ConfiguredDatabase: in.ConfiguredDatabase,
	})

	action := strings.TrimSpace(nullString(row.Command))
	if action == "" && row.Class.Valid {
		action = strings.TrimSpace(row.Class.String)
	}

	ev := pgaudit.PgauditEvent{
		EventID:         GenerateEventID(in.TargetID, row.SessionID, row.SessionLineNum, row.StatementID, row.SubstatementID),
		Timestamp:       logTime,
		Host:            in.Host,
		TargetID:        in.TargetID,
		PostgresMajor:   in.PostgresMajor,
		PgAuditVersion:  in.PgAuditVersion,
		User:            strings.TrimSpace(row.UserName),
		ApplicationName: strings.TrimSpace(nullString(row.ApplicationName)),
		SessionID:       strings.TrimSpace(row.SessionID),
		StatementID:     row.StatementID,
		SubstatementID:  row.SubstatementID,
		LogTime:         logTime,
		SessionLineNum:  row.SessionLineNum,
		Action:          action,
		ObjectType:      strings.TrimSpace(nullString(row.ObjectType)),
		Object:          strings.TrimSpace(nullString(row.ObjectName)),
		Statement:       strings.TrimSpace(nullString(row.Statement)),
	}
	analyze.ApplyDatabaseResolution(&ev, res)
	return ev
}

func detectLogEventDatabaseColumn(ctx context.Context, db *sql.DB, cached *bool) (bool, error) {
	if cached != nil {
		return *cached, nil
	}
	var exists bool
	if err := db.QueryRowContext(ctx, logEventDatabaseColumnSQL).Scan(&exists); err != nil {
		return false, err
	}
	return exists, nil
}

func nullString(v sql.NullString) string {
	if v.Valid {
		return v.String
	}
	return ""
}

// DedupeEventsByEventID keeps the first occurrence of each event_id in batch order.
func DedupeEventsByEventID(events []pgaudit.PgauditEvent) []pgaudit.PgauditEvent {
	if len(events) == 0 {
		return events
	}
	seen := make(map[string]struct{}, len(events))
	out := make([]pgaudit.PgauditEvent, 0, len(events))
	for _, ev := range events {
		id := strings.TrimSpace(ev.EventID)
		if id == "" {
			out = append(out, ev)
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, ev)
	}
	return out
}
