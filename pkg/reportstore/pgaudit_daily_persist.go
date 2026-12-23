package reportstore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
)

const upsertDailySummarySQL = `
	INSERT INTO pgaudit_daily_summaries (
		target_id, summary_date, host,
		event_count, privileged_count, role_change_count, schema_change_count, pii_access_count
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(target_id, summary_date) DO UPDATE SET
		host = CASE WHEN excluded.host != '' THEN excluded.host ELSE pgaudit_daily_summaries.host END,
		event_count = pgaudit_daily_summaries.event_count + excluded.event_count,
		privileged_count = pgaudit_daily_summaries.privileged_count + excluded.privileged_count,
		role_change_count = pgaudit_daily_summaries.role_change_count + excluded.role_change_count,
		schema_change_count = pgaudit_daily_summaries.schema_change_count + excluded.schema_change_count,
		pii_access_count = pgaudit_daily_summaries.pii_access_count + excluded.pii_access_count
`

const upsertDailyActionSQL = `
	INSERT INTO pgaudit_daily_action_counts (
		target_id, summary_date, report_class, action, count
	) VALUES (?, ?, ?, ?, ?)
	ON CONFLICT(target_id, summary_date, report_class, action) DO UPDATE SET
		count = pgaudit_daily_action_counts.count + excluded.count
`

const upsertDailyUserSQL = `
	INSERT INTO pgaudit_daily_user_counts (
		target_id, summary_date, report_class, user_name, action, count
	) VALUES (?, ?, ?, ?, ?, ?)
	ON CONFLICT(target_id, summary_date, report_class, user_name, action) DO UPDATE SET
		count = pgaudit_daily_user_counts.count + excluded.count
`

const insertSummaryBatchSQL = `
	INSERT INTO pgaudit_summary_batches (
		target_id, batch_end_log_time, batch_end_session_id, batch_end_session_line_num, applied_at
	) VALUES (?, ?, ?, ?, ?)
	ON CONFLICT(target_id, batch_end_log_time, batch_end_session_id, batch_end_session_line_num) DO NOTHING
`

// PersistPgauditDailyRollups merges v4 IST daily rollups and upserts sync state.
// Optional reportable events are stored in pgaudit_events when the batch is new
// (same idempotency key as rollups). Batch dedup prevents double-count on retries.
func PersistPgauditDailyRollups(ctx context.Context, db *sql.DB, host string, rollups pgauditdaily.DailyRollups, events []pgaudit.PgauditEvent, state PgauditSyncStateRow) error {
	if strings.TrimSpace(state.TargetID) == "" {
		return fmt.Errorf("target_id is required")
	}
	hasRollups := len(rollups.Summaries) > 0 || len(rollups.Actions) > 0 || len(rollups.Users) > 0
	if hasRollups {
		if err := summaryBatchKeyFromState(state); err != nil {
			return err
		}
	}
	return execWithRetry(ctx, 30, func() error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

		if hasRollups {
			newBatch, err := tryRecordSummaryBatch(ctx, db, tx, state)
			if err != nil {
				return err
			}
			if newBatch {
				if err := mergeDailyRollups(ctx, db, tx, state.TargetID, host, rollups); err != nil {
					return err
				}
				if err := insertPgauditEventsTx(ctx, db, tx, events); err != nil {
					return err
				}
			}
		}
		if _, err := tx.ExecContext(ctx, rebindQuery(db, upsertPgauditSyncStateSQL), pgauditSyncStateArgs(state)...); err != nil {
			return err
		}
		return tx.Commit()
	})
}

func summaryBatchKeyFromState(state PgauditSyncStateRow) error {
	if strings.TrimSpace(state.LastLogTime) == "" {
		return fmt.Errorf("last_log_time is required for daily rollup ingest")
	}
	return nil
}

func tryRecordSummaryBatch(ctx context.Context, db *sql.DB, tx *sql.Tx, state PgauditSyncStateRow) (bool, error) {
	appliedAt := time.Now().UTC().Format(time.RFC3339)
	res, err := tx.ExecContext(ctx, rebindQuery(db, insertSummaryBatchSQL),
		state.TargetID, state.LastLogTime, state.LastSessionID, state.LastSessionLineNum, appliedAt)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func mergeDailyRollups(ctx context.Context, db *sql.DB, tx *sql.Tx, targetID, host string, rollups pgauditdaily.DailyRollups) error {
	host = strings.TrimSpace(host)
	summaryQ := rebindQuery(db, upsertDailySummarySQL)
	actionQ := rebindQuery(db, upsertDailyActionSQL)
	userQ := rebindQuery(db, upsertDailyUserSQL)
	for _, s := range rollups.Summaries {
		date := strings.TrimSpace(s.SummaryDate)
		if date == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, summaryQ,
			targetID, date, host, s.EventCount, s.PrivilegedCount, s.RoleChangeCount, s.SchemaChangeCount, s.PiiAccessCount,
		); err != nil {
			return err
		}
	}
	for _, a := range rollups.Actions {
		if strings.TrimSpace(a.SummaryDate) == "" || strings.TrimSpace(a.Action) == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, actionQ,
			targetID, a.SummaryDate, a.ReportClass, a.Action, a.Count,
		); err != nil {
			return err
		}
	}
	for _, u := range rollups.Users {
		if strings.TrimSpace(u.SummaryDate) == "" || strings.TrimSpace(u.UserName) == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, userQ,
			targetID, u.SummaryDate, u.ReportClass, u.UserName, u.Action, u.Count,
		); err != nil {
			return err
		}
	}
	return nil
}

func insertPgauditEventsTx(ctx context.Context, db *sql.DB, tx *sql.Tx, events []pgaudit.PgauditEvent) error {
	events = filterReportableForPersist(events)
	if len(events) == 0 {
		return nil
	}
	insertQ := rebindQuery(db, insertPgauditEventSQL)
	syncedAt := time.Now().UTC().Format(time.RFC3339)
	for _, ev := range events {
		if strings.TrimSpace(ev.EventID) == "" {
			return fmt.Errorf("event_id is required")
		}
		row := PgauditEventFromModel(ev, uuid.NewString(), syncedAt)
		if _, err := tx.ExecContext(ctx, insertQ, pgauditInsertArgs(row)...); err != nil {
			return err
		}
	}
	return nil
}
