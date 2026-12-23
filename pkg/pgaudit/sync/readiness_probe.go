package sync

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

const (
	schemaExistsSQL = `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.tables
			WHERE table_schema = 'pgaudit' AND table_name = 'log_event'
		)
	`
	maxLogTimeSQL = `SELECT MAX(log_time) FROM pgaudit.log_event`
)

// ReadinessProbeInput supplies target metadata for readiness evaluation.
type ReadinessProbeInput struct {
	PostgresMajor  int
	AllowPG19      bool
	PgAuditVersion string
}

// ReadinessProbeResult captures analyzer and GUC signals from the target database.
type ReadinessProbeResult struct {
	SharedPreloadLibraries string
	PgAuditLog             string
	LogDestination         string
	LoggingCollector       string
	AnalyzerSchemaOK       bool
	LastAnalyzedLogTime    *time.Time
	// LastSourceAuditTime is T_source from a lightweight csvlog tail probe.
	// Nil when unavailable; SourceProbeError explains failure without inventing lag.
	LastSourceAuditTime *time.Time
	SourceProbeError    string
	ProbeError          string
}

// ProbeReadiness checks GUC settings and pgaudit_analyze schema activity signals.
func ProbeReadiness(ctx context.Context, db *sql.DB, in ReadinessProbeInput) ReadinessProbeResult {
	out := ReadinessProbeResult{}
	if db == nil {
		out.ProbeError = "database connection is required"
		return out
	}

	out.SharedPreloadLibraries = showSetting(ctx, db, "shared_preload_libraries")
	out.PgAuditLog = showSetting(ctx, db, "pgaudit.log")
	out.LogDestination = showSetting(ctx, db, "log_destination")
	out.LoggingCollector = showSetting(ctx, db, "logging_collector")

	var schemaOK bool
	if err := db.QueryRowContext(ctx, schemaExistsSQL).Scan(&schemaOK); err != nil {
		out.ProbeError = fmt.Sprintf("schema probe failed: %v", err)
		return out
	}
	out.AnalyzerSchemaOK = schemaOK
	if !schemaOK {
		return out
	}

	var lastLog sql.NullTime
	if err := db.QueryRowContext(ctx, maxLogTimeSQL).Scan(&lastLog); err != nil {
		out.ProbeError = fmt.Sprintf("activity probe failed: %v", err)
		return out
	}
	if lastLog.Valid {
		t := lastLog.Time.UTC()
		out.LastAnalyzedLogTime = &t
	}

	// Additive T_source probe: never blocks readiness evaluation on failure.
	source := ProbeSourceAuditTimestamp(ctx, db)
	out.LastSourceAuditTime = source.Timestamp
	out.SourceProbeError = source.Error
	return out
}

// EvaluateFromProbe maps probe output into a readiness result using Story 1 evaluator.
func EvaluateFromProbe(probe ReadinessProbeInput, signals ReadinessProbeResult, analyzerActivityOK bool, collectorSyncOK bool, lastSuccessfulSync *time.Time) pgaudit.ReadinessResult {
	return pgaudit.EvaluateReadiness(pgaudit.ReadinessInput{
		PostgresMajor:          probe.PostgresMajor,
		AllowPG19:              probe.AllowPG19,
		PgAuditVersion:         probe.PgAuditVersion,
		SharedPreloadLibraries: signals.SharedPreloadLibraries,
		PgAuditLog:             signals.PgAuditLog,
		LogDestination:         signals.LogDestination,
		LoggingCollector:       signals.LoggingCollector,
		AnalyzerSchemaOK:       signals.AnalyzerSchemaOK,
		AnalyzerActivityOK:     analyzerActivityOK,
		LastAnalyzedLogTime:    signals.LastAnalyzedLogTime,
		CollectorSyncOK:        collectorSyncOK,
		LastSuccessfulSync:     lastSuccessfulSync,
		ProbeError:             signals.ProbeError,
	})
}

func showSetting(ctx context.Context, db *sql.DB, name string) string {
	var val sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT setting FROM pg_settings WHERE name = $1`, name).Scan(&val); err != nil {
		return ""
	}
	if val.Valid {
		return strings.TrimSpace(val.String)
	}
	return ""
}
