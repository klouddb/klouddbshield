package reportstore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
)

const pgauditSettingsRowID = "global"

// PgauditSettings is the dashboard-saved PgAudit report timezone.
type PgauditSettings struct {
	Timezone string `json:"timezone"`
}

// GetPgauditSettings returns the saved dashboard timezone, or the default.
func GetPgauditSettings(ctx context.Context, db *sql.DB) (PgauditSettings, error) {
	var timezone string
	err := db.QueryRowContext(ctx, rebindQuery(db, `
		SELECT timezone FROM pgaudit_settings WHERE id = ?
	`), pgauditSettingsRowID).Scan(&timezone)
	if err == sql.ErrNoRows {
		return PgauditSettings{Timezone: pgauditdaily.DefaultTimezoneName}, nil
	}
	if err != nil {
		return PgauditSettings{}, err
	}
	normalized, err := pgauditdaily.NormalizeTimezone(timezone)
	if err != nil {
		return PgauditSettings{Timezone: pgauditdaily.DefaultTimezoneName}, nil
	}
	return PgauditSettings{Timezone: normalized}, nil
}

// PutPgauditSettings stores the dashboard report timezone.
func PutPgauditSettings(ctx context.Context, db *sql.DB, settings PgauditSettings) error {
	timezone, err := pgauditdaily.NormalizeTimezone(settings.Timezone)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = db.ExecContext(ctx, rebindQuery(db, `
		INSERT INTO pgaudit_settings (id, timezone, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			timezone = excluded.timezone,
			updated_at = excluded.updated_at
	`), pgauditSettingsRowID, timezone, now)
	if err != nil {
		return fmt.Errorf("save pgaudit settings: %w", err)
	}
	return nil
}

func savedPgauditTimezone(ctx context.Context, db *sql.DB) (string, *time.Location, error) {
	settings, err := GetPgauditSettings(ctx, db)
	if err != nil {
		return "", nil, err
	}
	loc, err := pgauditdaily.LocationFor(settings.Timezone)
	if err != nil {
		return pgauditdaily.DefaultTimezoneName, pgauditdaily.Location(), nil
	}
	return settings.Timezone, loc, nil
}

func resolveReportTimezone(ctx context.Context, db *sql.DB, requested string) (string, *time.Location, error) {
	if strings.TrimSpace(requested) != "" {
		name, err := pgauditdaily.NormalizeTimezone(requested)
		if err != nil {
			return "", nil, err
		}
		loc, err := pgauditdaily.LocationFor(name)
		if err != nil {
			return "", nil, err
		}
		return name, loc, nil
	}
	return savedPgauditTimezone(ctx, db)
}
