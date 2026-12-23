package analyze

import (
	"strings"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

// DatabaseResolution is the result of resolving an event database name.
type DatabaseResolution struct {
	Database            string
	DatabaseUnavailable bool
}

// DatabaseResolverInput supplies log-derived and configured database hints.
// ResolveDatabase never calls current_database() and never fabricates a value.
type DatabaseResolverInput struct {
	// LogSourceDatabase is extracted from audit/log sources (log_event fields,
	// log_line_prefix %d, or parseable connection/auth log messages).
	LogSourceDatabase string
	// ConfiguredDatabase is the target/analyzer database from postgres/pgaudit config.
	ConfiguredDatabase string
}

// ResolveDatabase applies the locked 3-priority resolver:
//  1. Log/audit source database
//  2. Configured target/analyzer database
//  3. Empty string with DatabaseUnavailable=true
//
// pgaudit.session has no database column; callers must not substitute current_database().
func ResolveDatabase(in DatabaseResolverInput) DatabaseResolution {
	if db := strings.TrimSpace(in.LogSourceDatabase); db != "" {
		return DatabaseResolution{Database: db, DatabaseUnavailable: false}
	}
	if db := strings.TrimSpace(in.ConfiguredDatabase); db != "" {
		return DatabaseResolution{Database: db, DatabaseUnavailable: false}
	}
	return DatabaseResolution{Database: "", DatabaseUnavailable: true}
}

// ApplyDatabaseResolution mutates event database fields from resolver output.
func ApplyDatabaseResolution(event *pgaudit.PgauditEvent, resolution DatabaseResolution) {
	if event == nil {
		return
	}
	event.Database = resolution.Database
	event.DatabaseUnavailable = resolution.DatabaseUnavailable
}
