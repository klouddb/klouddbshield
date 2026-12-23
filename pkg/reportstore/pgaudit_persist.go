package reportstore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
)

const insertPgauditEventSQL = `
	INSERT INTO pgaudit_events (
		id, event_id, target_id, host, timestamp, user_name, application_name,
		database_name, database_unavailable, session_id, statement_id, substatement_id,
		log_time, session_line_num, action, object_type, object_name, statement,
		report_class, activity_class, is_privileged, classifier_version,
		is_pii_access, pii_columns,
		postgres_major, pgaudit_version, synced_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(event_id) DO NOTHING
`

const upsertPgauditSyncStateSQL = `
	INSERT INTO pgaudit_sync_state (
		target_id, last_log_time, last_session_id, last_session_line_num,
		last_successful_collector_sync, last_collected_event_timestamp,
		collector_error_state, postgres_major, pgaudit_version, readiness_status,
		last_analyzed_log_time, last_source_audit_timestamp
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(target_id) DO UPDATE SET
		last_log_time = excluded.last_log_time,
		last_session_id = excluded.last_session_id,
		last_session_line_num = excluded.last_session_line_num,
		last_successful_collector_sync = excluded.last_successful_collector_sync,
		last_collected_event_timestamp = excluded.last_collected_event_timestamp,
		collector_error_state = excluded.collector_error_state,
		postgres_major = excluded.postgres_major,
		pgaudit_version = excluded.pgaudit_version,
		readiness_status = excluded.readiness_status,
		last_analyzed_log_time = excluded.last_analyzed_log_time,
		last_source_audit_timestamp = excluded.last_source_audit_timestamp
`

// PersistPgauditEventsBatchAtomic inserts all events in one transaction.
// Only reportable events are stored; others are skipped. Duplicate event_id
// values are skipped (ON CONFLICT DO NOTHING). If any insert fails, the entire
// batch is rolled back.
func PersistPgauditEventsBatchAtomic(ctx context.Context, db *sql.DB, events []pgaudit.PgauditEvent) error {
	events = filterReportableForPersist(events)
	if len(events) == 0 {
		return nil
	}
	return execWithRetry(ctx, 30, func() error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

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
		return tx.Commit()
	})
}

func pgauditInsertArgs(row PgauditEventRow) []interface{} {
	return []interface{}{
		row.ID, row.EventID, row.TargetID, row.Host, row.Timestamp,
		row.UserName, row.ApplicationName, row.DatabaseName, row.DatabaseUnavailable,
		row.SessionID, row.StatementID, row.SubstatementID,
		row.LogTime, row.SessionLineNum,
		row.Action, row.ObjectType, row.ObjectName, row.Statement,
		row.ReportClass, row.ActivityClass, row.IsPrivileged, row.ClassifierVersion,
		row.IsPiiAccess, row.PiiColumns,
		row.PostgresMajor, row.PgAuditVersion, row.SyncedAt,
	}
}

// PersistPgauditIngestAtomic inserts reportable events and upserts sync state
// in one transaction. Non-reportable events are ignored. An empty event list
// still updates sync_state (cursor advancement after an all-discarded batch).
// Duplicate event_id values are skipped. If any step fails, the entire ingest rolls back.
func PersistPgauditIngestAtomic(ctx context.Context, db *sql.DB, events []pgaudit.PgauditEvent, state PgauditSyncStateRow) error {
	if strings.TrimSpace(state.TargetID) == "" {
		return fmt.Errorf("target_id is required")
	}
	events = filterReportableForPersist(events)
	return execWithRetry(ctx, 30, func() error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()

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
		if _, err := tx.ExecContext(ctx, rebindQuery(db, upsertPgauditSyncStateSQL), pgauditSyncStateArgs(state)...); err != nil {
			return err
		}
		return tx.Commit()
	})
}

// filterReportableForPersist keeps storable events (classic reportable + PII access).
func filterReportableForPersist(events []pgaudit.PgauditEvent) []pgaudit.PgauditEvent {
	if len(events) == 0 {
		return nil
	}
	out := make([]pgaudit.PgauditEvent, 0, len(events))
	for _, ev := range events {
		if !analyze.ShouldPersist(ev) {
			continue
		}
		activity, privileged := analyze.DeriveStoredClassification(ev)
		ev.ActivityClass = activity
		ev.IsPrivileged = privileged
		ev.ReportClass = pgaudit.DeriveLegacyReportClass(activity, privileged)
		out = append(out, pgaudit.ToCompactReportEvent(ev).ToPgauditEvent())
	}
	return out
}

func pgauditSyncStateArgs(state PgauditSyncStateRow) []interface{} {
	return []interface{}{
		state.TargetID, state.LastLogTime, state.LastSessionID, state.LastSessionLineNum,
		state.LastSuccessfulCollectorSync, state.LastCollectedEventTimestamp,
		state.CollectorErrorState, state.PostgresMajor, state.PgAuditVersion, state.ReadinessStatus,
		state.LastAnalyzedLogTime, state.LastSourceAuditTimestamp,
	}
}

// UpsertPgauditSyncState stores or replaces sync cursor state for a target.
func UpsertPgauditSyncState(ctx context.Context, db *sql.DB, state PgauditSyncStateRow) error {
	if strings.TrimSpace(state.TargetID) == "" {
		return fmt.Errorf("target_id is required")
	}
	_, err := db.ExecContext(ctx, rebindQuery(db, upsertPgauditSyncStateSQL), pgauditSyncStateArgs(state)...)
	return err
}

// GetPgauditSyncState returns sync state for a target, or nil when absent.
func GetPgauditSyncState(ctx context.Context, db *sql.DB, targetID string) (*PgauditSyncStateRow, error) {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return nil, fmt.Errorf("target_id is required")
	}
	var state PgauditSyncStateRow
	err := db.QueryRowContext(ctx, rebindQuery(db, `
		SELECT target_id, last_log_time, last_session_id, last_session_line_num,
			last_successful_collector_sync, last_collected_event_timestamp,
			collector_error_state, postgres_major, pgaudit_version, readiness_status,
			last_analyzed_log_time, last_source_audit_timestamp
		FROM pgaudit_sync_state WHERE target_id = ?
	`), targetID).Scan(
		&state.TargetID, &state.LastLogTime, &state.LastSessionID, &state.LastSessionLineNum,
		&state.LastSuccessfulCollectorSync, &state.LastCollectedEventTimestamp,
		&state.CollectorErrorState, &state.PostgresMajor, &state.PgAuditVersion, &state.ReadinessStatus,
		&state.LastAnalyzedLogTime, &state.LastSourceAuditTimestamp,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &state, nil
}

// UpsertPgauditApproval stores or replaces approval metadata for an event.
func UpsertPgauditApproval(ctx context.Context, db *sql.DB, approval PgauditApprovalRow) error {
	if strings.TrimSpace(approval.EventID) == "" {
		return fmt.Errorf("event_id is required")
	}
	_, err := db.ExecContext(ctx, rebindQuery(db, `
		INSERT INTO pgaudit_approvals (event_id, status, ticket_id, notes, updated_at, updated_by)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(event_id) DO UPDATE SET
			status = excluded.status,
			ticket_id = excluded.ticket_id,
			notes = excluded.notes,
			updated_at = excluded.updated_at,
			updated_by = excluded.updated_by
	`), approval.EventID, approval.Status, approval.TicketID, approval.Notes,
		approval.UpdatedAt, approval.UpdatedBy)
	return err
}

// GetPgauditApproval returns approval metadata for an event, or nil when absent.
func GetPgauditApproval(ctx context.Context, db *sql.DB, eventID string) (*PgauditApprovalRow, error) {
	eventID = strings.TrimSpace(eventID)
	if eventID == "" {
		return nil, fmt.Errorf("event_id is required")
	}
	var approval PgauditApprovalRow
	err := db.QueryRowContext(ctx, rebindQuery(db, `
		SELECT event_id, status, ticket_id, notes, updated_at, updated_by
		FROM pgaudit_approvals WHERE event_id = ?
	`), eventID).Scan(
		&approval.EventID, &approval.Status, &approval.TicketID,
		&approval.Notes, &approval.UpdatedAt, &approval.UpdatedBy,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &approval, nil
}

// CountPgauditEventsByEventID counts stored rows for a single event_id (0 or 1).
func CountPgauditEventsByEventID(ctx context.Context, db *sql.DB, eventID string) (int, error) {
	var count int
	err := db.QueryRowContext(ctx, rebindQuery(db, `
		SELECT COUNT(*) FROM pgaudit_events WHERE event_id = ?
	`), strings.TrimSpace(eventID)).Scan(&count)
	return count, err
}

// CountPgauditEvents returns the total number of stored PgAudit events.
func CountPgauditEvents(ctx context.Context, db *sql.DB) (int, error) {
	var count int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pgaudit_events`).Scan(&count)
	return count, err
}
