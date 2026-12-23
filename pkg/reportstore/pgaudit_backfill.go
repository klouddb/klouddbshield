package reportstore

import (
	"context"
	"database/sql"

	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
)

// backfillSelectSQL reads only the columns classification depends on.
const backfillSelectSQL = `
	SELECT event_id, user_name, action, object_type, object_name, statement, report_class
	FROM pgaudit_events
	WHERE classifier_version < ?
	LIMIT ?
`

const backfillUpdateSQL = `
	UPDATE pgaudit_events
	SET activity_class = ?, is_privileged = ?, classifier_version = ?
	WHERE event_id = ?
`

// pgauditBackfillBatch bounds memory and transaction size per pass.
const pgauditBackfillBatch = 500

// BackfillPgauditClassification recalculates activity_class and is_privileged
// for rows written before the current classifier version, and returns how many
// rows it updated.
//
// It derives everything from columns already stored on each row, so it needs no
// PostgreSQL connection: a historical report_class of 'privileged' is itself the
// record that the user was privileged, while the activity is recomputed from
// action and statement.
//
// The function is idempotent and versioned. Rows are stamped with the current
// classifier version, so a second run updates nothing. No row is inserted,
// deleted, or has its event_id changed.
func BackfillPgauditClassification(ctx context.Context, db *sql.DB) (int, error) {
	if db == nil {
		return 0, nil
	}
	total := 0
	for {
		updated, err := backfillPgauditOnce(ctx, db)
		if err != nil {
			return total, err
		}
		if updated == 0 {
			return total, nil
		}
		total += updated
	}
}

func backfillPgauditOnce(ctx context.Context, db *sql.DB) (int, error) {
	rows, err := db.QueryContext(ctx, rebindQuery(db, backfillSelectSQL), PgauditClassifierVersion, pgauditBackfillBatch)
	if err != nil {
		return 0, err
	}

	type pending struct {
		eventID       string
		activityClass string
		isPrivileged  int
	}
	var batch []pending

	for rows.Next() {
		var r PgauditEventRow
		if err := rows.Scan(
			&r.EventID, &r.UserName, &r.Action, &r.ObjectType,
			&r.ObjectName, &r.Statement, &r.ReportClass,
		); err != nil {
			_ = rows.Close()
			return 0, err
		}
		activityClass, privileged := analyze.DeriveStoredClassification(PgauditEventToModel(r))
		isPrivileged := 0
		if privileged {
			isPrivileged = 1
		}
		batch = append(batch, pending{
			eventID:       r.EventID,
			activityClass: activityClass,
			isPrivileged:  isPrivileged,
		})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if len(batch) == 0 {
		return 0, nil
	}

	err = execWithRetry(ctx, 30, func() error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		updateQ := rebindQuery(db, backfillUpdateSQL)
		for _, p := range batch {
			if _, err := tx.ExecContext(ctx, updateQ,
				p.activityClass, p.isPrivileged, PgauditClassifierVersion, p.eventID,
			); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
	if err != nil {
		return 0, err
	}
	return len(batch), nil
}
