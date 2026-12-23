package service

import (
	"context"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
	"github.com/klouddb/klouddbshield/pkg/reportstore"
)

// PersistPgauditIngest atomically stores a collector batch and sync cursor state.
func (s *Service) PersistPgauditIngest(ctx context.Context, events []pgaudit.PgauditEvent, state reportstore.PgauditSyncStateRow) error {
	if err := s.requireRepo(); err != nil {
		return err
	}
	return s.Repo.PersistPgauditIngest(ctx, events, state)
}

// PersistPgauditDailyRollups stores v4 IST daily summaries and optional detail rows.
func (s *Service) PersistPgauditDailyRollups(ctx context.Context, host string, rollups pgauditdaily.DailyRollups, events []pgaudit.PgauditEvent, state reportstore.PgauditSyncStateRow) error {
	if err := s.requireRepo(); err != nil {
		return err
	}
	return s.Repo.PersistPgauditDailyRollups(ctx, host, rollups, events, state)
}

// GetPgauditSettings returns the dashboard report timezone.
func (s *Service) GetPgauditSettings(ctx context.Context) (reportstore.PgauditSettings, error) {
	if err := s.requireRepo(); err != nil {
		return reportstore.PgauditSettings{Timezone: pgauditdaily.DefaultTimezoneName}, err
	}
	return s.Repo.GetPgauditSettings(ctx)
}

// PutPgauditSettings stores the dashboard report timezone.
func (s *Service) PutPgauditSettings(ctx context.Context, settings reportstore.PgauditSettings) (reportstore.PgauditSettings, error) {
	if err := s.requireRepo(); err != nil {
		return reportstore.PgauditSettings{}, err
	}
	timezone, err := pgauditdaily.NormalizeTimezone(settings.Timezone)
	if err != nil {
		return reportstore.PgauditSettings{}, err
	}
	settings.Timezone = timezone
	if err := s.Repo.PutPgauditSettings(ctx, settings); err != nil {
		return reportstore.PgauditSettings{}, err
	}
	return settings, nil
}

func (s *Service) pgauditTimezone(ctx context.Context) (string, error) {
	settings, err := s.GetPgauditSettings(ctx)
	if err != nil {
		return "", err
	}
	return settings.Timezone, nil
}

// GetPgauditSyncState returns stored sync cursor state for a target.
func (s *Service) GetPgauditSyncState(ctx context.Context, targetID string) (*reportstore.PgauditSyncStateRow, error) {
	if err := s.requireRepo(); err != nil {
		return nil, err
	}
	return s.Repo.GetPgauditSyncState(ctx, targetID)
}

// GetPIIReportJSON returns the latest PII scanner JSON for a target (collector inventory).
func (s *Service) GetPIIReportJSON(ctx context.Context, targetID string) ([]byte, error) {
	if err := s.requireRepo(); err != nil {
		return nil, err
	}
	return s.Repo.GetPIIReportJSON(ctx, targetID)
}
