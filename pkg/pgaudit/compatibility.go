package pgaudit

import (
	"context"
	"database/sql"
	"strings"
	"sync"

	"github.com/klouddb/klouddbshield/postgresconfig"
)

// OfficialSupportTier reflects pgAudit upstream documentation only.
type OfficialSupportTier string

const (
	OfficialSupportOfficiallySupported OfficialSupportTier = "officially_supported"
	OfficialSupportExperimental        OfficialSupportTier = "experimental"
	OfficialSupportUnsupported         OfficialSupportTier = "unsupported"
)

// KloudDBValidationTier reflects KloudDB integration test matrix status.
// official_pgAudit_support != validated_kloudDB_support
type KloudDBValidationTier string

const (
	KloudDBValidationValidated    KloudDBValidationTier = "validated"
	KloudDBValidationNotValidated KloudDBValidationTier = "not_validated"
	KloudDBValidationExperimental KloudDBValidationTier = "experimental"
	KloudDBValidationUnsupported  KloudDBValidationTier = "unsupported"
)

const (
	pgMajorMinOfficial  = 14
	pgMajorMaxOfficial  = 18
	pgMajorExperimental = 19
)

// PgAuditExtVersionSQL returns the installed pgAudit extension version at runtime.
const PgAuditExtVersionSQL = `SELECT extversion FROM pg_extension WHERE extname = 'pgaudit'`

var (
	kloudDBValidatedMu sync.RWMutex
	kloudDBValidated   = map[int]bool{}
)

// ParsePostgresMajor delegates to postgresconfig.ParsePostgresMajor.
func ParsePostgresMajor(version string) int {
	return postgresconfig.ParsePostgresMajor(version)
}

// OfficialSupportForMajor maps a PostgreSQL major to pgAudit official support tier.
func OfficialSupportForMajor(major int, allowPG19 bool) OfficialSupportTier {
	switch {
	case major >= pgMajorMinOfficial && major <= pgMajorMaxOfficial:
		return OfficialSupportOfficiallySupported
	case major == pgMajorExperimental && allowPG19:
		return OfficialSupportExperimental
	case major == pgMajorExperimental:
		return OfficialSupportExperimental
	default:
		return OfficialSupportUnsupported
	}
}

// KloudDBValidationForMajor maps a PostgreSQL major to KloudDB validation tier.
func KloudDBValidationForMajor(major int, allowPG19 bool) KloudDBValidationTier {
	if major < pgMajorMinOfficial {
		return KloudDBValidationUnsupported
	}
	if major == pgMajorExperimental {
		if allowPG19 {
			return KloudDBValidationExperimental
		}
		return KloudDBValidationExperimental
	}
	if major > pgMajorExperimental {
		return KloudDBValidationUnsupported
	}
	kloudDBValidatedMu.RLock()
	validated := kloudDBValidated[major]
	kloudDBValidatedMu.RUnlock()
	if validated {
		return KloudDBValidationValidated
	}
	return KloudDBValidationNotValidated
}

// MarkKloudDBValidated marks a PostgreSQL major as KloudDB-validated (test helper).
func MarkKloudDBValidated(major int) {
	kloudDBValidatedMu.Lock()
	kloudDBValidated[major] = true
	kloudDBValidatedMu.Unlock()
}

// ResetKloudDBValidated clears KloudDB validation overrides (test helper).
func ResetKloudDBValidated() {
	kloudDBValidatedMu.Lock()
	kloudDBValidated = map[int]bool{}
	kloudDBValidatedMu.Unlock()
}

// NormalizePgAuditExtVersion trims and normalizes extversion from pg_extension.
func NormalizePgAuditExtVersion(version string) string {
	return strings.TrimSpace(version)
}

// QueryPgAuditExtVersion reads the live pgAudit extversion from pg_extension.
// Returns ("", false, nil) when the extension is not installed.
func QueryPgAuditExtVersion(ctx context.Context, db *sql.DB) (string, bool, error) {
	if db == nil {
		return "", false, nil
	}
	var version sql.NullString
	err := db.QueryRowContext(ctx, PgAuditExtVersionSQL).Scan(&version)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !version.Valid {
		return "", false, nil
	}
	normalized := NormalizePgAuditExtVersion(version.String)
	if normalized == "" {
		return "", false, nil
	}
	return normalized, true, nil
}
