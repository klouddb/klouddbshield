package reportstore

import (
	"context"
	"database/sql"
)

// EnsurePgauditSchema creates PgAudit dashboard storage tables.
// New ingest writes IST daily summaries and capped rollups only.
// pgaudit_events remains for legacy v1/v2 rows.
func EnsurePgauditSchema(ctx context.Context, db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS pgaudit_events (
			id TEXT PRIMARY KEY,
			event_id TEXT NOT NULL UNIQUE,
			target_id TEXT NOT NULL,
			host TEXT NOT NULL DEFAULT '',
			timestamp TEXT NOT NULL DEFAULT '',
			user_name TEXT NOT NULL DEFAULT '',
			application_name TEXT NOT NULL DEFAULT '',
			database_name TEXT NOT NULL DEFAULT '',
			database_unavailable INTEGER NOT NULL DEFAULT 0,
			session_id TEXT NOT NULL DEFAULT '',
			statement_id INTEGER NOT NULL DEFAULT 0,
			substatement_id INTEGER NOT NULL DEFAULT 0,
			log_time TEXT NOT NULL DEFAULT '',
			session_line_num INTEGER NOT NULL DEFAULT 0,
			action TEXT NOT NULL DEFAULT '',
			object_type TEXT NOT NULL DEFAULT '',
			object_name TEXT NOT NULL DEFAULT '',
			statement TEXT NOT NULL DEFAULT '',
			report_class TEXT NOT NULL DEFAULT '',
			postgres_major INTEGER NOT NULL DEFAULT 0,
			pgaudit_version TEXT NOT NULL DEFAULT '',
			synced_at TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_sync_state (
			target_id TEXT PRIMARY KEY,
			last_log_time TEXT NOT NULL DEFAULT '',
			last_session_id TEXT NOT NULL DEFAULT '',
			last_session_line_num INTEGER NOT NULL DEFAULT 0,
			last_successful_collector_sync TEXT NOT NULL DEFAULT '',
			last_collected_event_timestamp TEXT NOT NULL DEFAULT '',
			collector_error_state TEXT NOT NULL DEFAULT '',
			postgres_major INTEGER NOT NULL DEFAULT 0,
			pgaudit_version TEXT NOT NULL DEFAULT '',
			readiness_status TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_approvals (
			event_id TEXT PRIMARY KEY REFERENCES pgaudit_events(event_id),
			status TEXT NOT NULL DEFAULT '',
			ticket_id TEXT NOT NULL DEFAULT '',
			notes TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL DEFAULT '',
			updated_by TEXT NOT NULL DEFAULT ''
		)`,
		// Independent classification columns; report_class is retained for
		// backward compatibility. SQLite has no ADD COLUMN IF NOT EXISTS, so
		// duplicate-column errors are ignored below.
		`ALTER TABLE pgaudit_events ADD COLUMN activity_class TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE pgaudit_events ADD COLUMN is_privileged INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE pgaudit_events ADD COLUMN classifier_version INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE pgaudit_events ADD COLUMN is_pii_access INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE pgaudit_events ADD COLUMN pii_columns TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX IF NOT EXISTS idx_pgaudit_events_activity ON pgaudit_events(activity_class)`,
		`CREATE INDEX IF NOT EXISTS idx_pgaudit_events_privileged ON pgaudit_events(is_privileged)`,
		`CREATE INDEX IF NOT EXISTS idx_pgaudit_events_classifier ON pgaudit_events(classifier_version)`,
		`CREATE INDEX IF NOT EXISTS idx_pgaudit_events_timestamp ON pgaudit_events(timestamp)`,
		// Analyzer lag telemetry (additive). Populated by collector readiness cycle.
		`ALTER TABLE pgaudit_sync_state ADD COLUMN last_analyzed_log_time TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE pgaudit_sync_state ADD COLUMN last_source_audit_timestamp TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE IF NOT EXISTS pgaudit_daily_summaries (
			target_id TEXT NOT NULL,
			summary_date TEXT NOT NULL,
			host TEXT NOT NULL DEFAULT '',
			event_count INTEGER NOT NULL DEFAULT 0,
			privileged_count INTEGER NOT NULL DEFAULT 0,
			role_change_count INTEGER NOT NULL DEFAULT 0,
			schema_change_count INTEGER NOT NULL DEFAULT 0,
			pii_access_count INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (target_id, summary_date)
		)`,
		`ALTER TABLE pgaudit_daily_summaries ADD COLUMN pii_access_count INTEGER NOT NULL DEFAULT 0`,
		`CREATE INDEX IF NOT EXISTS idx_pgaudit_daily_summaries_host ON pgaudit_daily_summaries(host)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_daily_action_counts (
			target_id TEXT NOT NULL,
			summary_date TEXT NOT NULL,
			report_class TEXT NOT NULL,
			action TEXT NOT NULL,
			count INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (target_id, summary_date, report_class, action)
		)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_daily_user_counts (
			target_id TEXT NOT NULL,
			summary_date TEXT NOT NULL,
			report_class TEXT NOT NULL,
			user_name TEXT NOT NULL,
			action TEXT NOT NULL DEFAULT '',
			count INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (target_id, summary_date, report_class, user_name, action)
		)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_summary_batches (
			target_id TEXT NOT NULL,
			batch_end_log_time TEXT NOT NULL,
			batch_end_session_id TEXT NOT NULL,
			batch_end_session_line_num INTEGER NOT NULL,
			applied_at TEXT NOT NULL,
			PRIMARY KEY (target_id, batch_end_log_time, batch_end_session_id, batch_end_session_line_num)
		)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_daily_approvals (
			target_id TEXT NOT NULL,
			summary_date TEXT NOT NULL,
			report_class TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT '',
			ticket_id TEXT NOT NULL DEFAULT '',
			notes TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL DEFAULT '',
			updated_by TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (target_id, summary_date, report_class)
		)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_settings (
			id TEXT PRIMARY KEY,
			timezone TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL DEFAULT ''
		)`,
	}
	for _, s := range stmts {
		if _, err := db.ExecContext(ctx, s); err != nil {
			if isIgnorableMigrationErr(err) {
				continue
			}
			return err
		}
	}
	if err := migrateDailyUserCountsActionPK(ctx, db); err != nil {
		return err
	}
	_, err := BackfillPgauditClassification(ctx, db)
	return err
}

// migrateDailyUserCountsActionPK rebuilds user counts so GRANT/ALTER ROLE
// can be stored per user without colliding with the class total.
func migrateDailyUserCountsActionPK(ctx context.Context, db *sql.DB) error {
	needed, err := dailyUserCountsNeedsActionPK(ctx, db)
	if err != nil || !needed {
		return err
	}
	if _, err := db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS pgaudit_daily_user_counts_v4 (
			target_id TEXT NOT NULL,
			summary_date TEXT NOT NULL,
			report_class TEXT NOT NULL,
			user_name TEXT NOT NULL,
			action TEXT NOT NULL DEFAULT '',
			count INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (target_id, summary_date, report_class, user_name, action)
		)`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `
		INSERT OR IGNORE INTO pgaudit_daily_user_counts_v4 (
			target_id, summary_date, report_class, user_name, action, count
		)
		SELECT target_id, summary_date, report_class, user_name, COALESCE(action, ''), count
		FROM pgaudit_daily_user_counts`); err != nil {
		_, _ = db.ExecContext(ctx, `
			INSERT OR IGNORE INTO pgaudit_daily_user_counts_v4 (
				target_id, summary_date, report_class, user_name, action, count
			)
			SELECT target_id, summary_date, report_class, user_name, '', count
			FROM pgaudit_daily_user_counts`)
	}
	if _, err := db.ExecContext(ctx, `DROP TABLE IF EXISTS pgaudit_daily_user_counts`); err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `ALTER TABLE pgaudit_daily_user_counts_v4 RENAME TO pgaudit_daily_user_counts`)
	return err
}

func dailyUserCountsNeedsActionPK(ctx context.Context, db *sql.DB) (bool, error) {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(pgaudit_daily_user_counts)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	hasAction := false
	pkCols := 0
	found := false
	for rows.Next() {
		var cid, notnull, pk int
		var name, colType string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		found = true
		if name == "action" {
			hasAction = true
		}
		if pk > 0 {
			pkCols++
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	return !hasAction || pkCols < 5, nil
}
