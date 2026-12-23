package pgaudit

import (
	"strings"
	"time"
)

// ReadinessStatus describes PgAudit collection readiness for a target host.
type ReadinessStatus string

const (
	ReadinessReady         ReadinessStatus = "ready"
	ReadinessUnsupported   ReadinessStatus = "unsupported"
	ReadinessNotConfigured ReadinessStatus = "not_configured"
	ReadinessError         ReadinessStatus = "error"
)

// ReadinessInput captures GUC, compatibility, and analyzer signals for evaluation.
// Analyzer activity reflects observed processing in pgaudit_analyze tables, not process liveness.
type ReadinessInput struct {
	PostgresMajor          int
	AllowPG19              bool
	PgAuditVersion         string
	SharedPreloadLibraries string
	PgAuditLog             string
	LogDestination         string
	LoggingCollector       string
	AnalyzerSchemaOK       bool
	AnalyzerActivityOK     bool
	LastAnalyzerActivity   *time.Time
	LastAnalyzedLogTime    *time.Time
	CollectorSyncOK        bool
	LastSuccessfulSync     *time.Time
	ProbeError             string
}

// ReadinessResult is the evaluated readiness payload for APIs and collectors.
type ReadinessResult struct {
	Status               ReadinessStatus
	Message              string
	PostgresMajor        int
	OfficialSupport      OfficialSupportTier
	KloudDBValidation    KloudDBValidationTier
	PgAuditVersion       string
	PgAuditInstalled     bool
	PgAuditLogOK         bool
	CSVLoggingOK         bool
	AnalyzerSchemaOK     bool
	AnalyzerActivityOK   bool
	LastAnalyzerActivity *time.Time
	LastAnalyzedLogTime  *time.Time
	CollectorSyncOK      bool
	LastSuccessfulSync   *time.Time
}

// CheckPgAuditInstalled mirrors critical check #16 (shared_preload_libraries includes pgaudit).
func CheckPgAuditInstalled(sharedPreloadLibraries string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(sharedPreloadLibraries)), "pgaudit")
}

// CheckPgAuditLogOK mirrors critical check #17 (pgaudit.log includes role, ddl, write).
func CheckPgAuditLogOK(pgauditLog string) bool {
	lower := strings.ToLower(strings.TrimSpace(pgauditLog))
	if lower == "" {
		return false
	}
	for _, part := range []string{"role", "ddl", "write"} {
		if !strings.Contains(lower, part) {
			return false
		}
	}
	return true
}

// CheckCSVLoggingOK mirrors critical check #15 (persistent CSV logging for pgaudit_analyze).
func CheckCSVLoggingOK(logDestination, loggingCollector string) bool {
	dest := strings.TrimSpace(logDestination)
	collector := strings.TrimSpace(loggingCollector)
	if dest == "" && collector == "" {
		return false
	}
	if strings.EqualFold(collector, "on") &&
		(strings.Contains(strings.ToLower(dest), "csvlog") || dest != "") {
		return true
	}
	if strings.Contains(strings.ToLower(dest), "syslog") {
		return true
	}
	if dest != "" && !strings.EqualFold(dest, "stderr") {
		return true
	}
	if strings.EqualFold(collector, "off") && strings.EqualFold(dest, "stderr") {
		return false
	}
	return dest != ""
}

// EvaluateReadiness derives readiness from compatibility, GUC checks, schema, and observed analyzer activity.
func EvaluateReadiness(in ReadinessInput) ReadinessResult {
	out := ReadinessResult{
		PostgresMajor:        in.PostgresMajor,
		OfficialSupport:      OfficialSupportForMajor(in.PostgresMajor, in.AllowPG19),
		KloudDBValidation:    KloudDBValidationForMajor(in.PostgresMajor, in.AllowPG19),
		PgAuditVersion:       strings.TrimSpace(in.PgAuditVersion),
		PgAuditInstalled:     CheckPgAuditInstalled(in.SharedPreloadLibraries),
		PgAuditLogOK:         CheckPgAuditLogOK(in.PgAuditLog),
		CSVLoggingOK:         CheckCSVLoggingOK(in.LogDestination, in.LoggingCollector),
		AnalyzerSchemaOK:     in.AnalyzerSchemaOK,
		AnalyzerActivityOK:   in.AnalyzerActivityOK,
		LastAnalyzerActivity: in.LastAnalyzerActivity,
		LastAnalyzedLogTime:  in.LastAnalyzedLogTime,
		CollectorSyncOK:      in.CollectorSyncOK,
		LastSuccessfulSync:   in.LastSuccessfulSync,
	}

	if strings.TrimSpace(in.ProbeError) != "" {
		out.Status = ReadinessError
		out.Message = strings.TrimSpace(in.ProbeError)
		return out
	}

	if out.OfficialSupport == OfficialSupportUnsupported {
		out.Status = ReadinessUnsupported
		out.Message = unsupportedPGMessage(in.PostgresMajor)
		return out
	}

	if !out.PgAuditInstalled {
		out.Status = ReadinessNotConfigured
		out.Message = "pgAudit is not enabled in shared_preload_libraries."
		return out
	}
	if !out.PgAuditLogOK {
		out.Status = ReadinessNotConfigured
		out.Message = "pgaudit.log must include role, ddl, and write."
		return out
	}
	if !out.CSVLoggingOK {
		out.Status = ReadinessNotConfigured
		out.Message = "CSV logging is not configured (log_destination/logging_collector)."
		return out
	}
	if !out.AnalyzerSchemaOK {
		out.Status = ReadinessNotConfigured
		out.Message = "pgaudit_analyze schema tables are not present."
		return out
	}
	if !out.AnalyzerActivityOK {
		out.Status = ReadinessNotConfigured
		out.Message = "Analyzer schema exists but no recent analyzer activity detected."
		return out
	}

	out.Status = ReadinessReady
	out.Message = "PgAudit collection is ready."
	return out
}

func unsupportedPGMessage(major int) string {
	if major > 0 && major < pgMajorMinOfficial {
		return "PostgreSQL major versions below 14 are unsupported for PgAudit collection."
	}
	if major == pgMajorExperimental {
		return "PostgreSQL 19 requires allow_pg19=true for experimental PgAudit collection."
	}
	if major > pgMajorExperimental {
		return "PostgreSQL major version is not supported by pgAudit."
	}
	return "PostgreSQL major version is unsupported for PgAudit collection."
}
