package analyze

import (
	"strings"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
)

// PrivilegedContext carries superuser metadata and configured privileged identities.
// Superuser detection uses pg_roles.rolsuper — role names alone are insufficient.
type PrivilegedContext struct {
	SuperuserUsers     map[string]struct{}
	ConfiguredUsers    []string
	ConfiguredRoles    []string
	UserRoleMembership map[string][]string // user -> role names
}

// IsPrivileged reports whether the event user is a PostgreSQL superuser (rolsuper)
// or matches configured privileged users/roles.
func IsPrivileged(user string, ctx PrivilegedContext) bool {
	user = strings.TrimSpace(user)
	if user == "" {
		return false
	}
	if _, ok := ctx.SuperuserUsers[user]; ok {
		return true
	}
	for _, u := range ctx.ConfiguredUsers {
		if strings.EqualFold(strings.TrimSpace(u), user) {
			return true
		}
	}
	for _, role := range ctx.ConfiguredRoles {
		role = strings.TrimSpace(role)
		if role == "" {
			continue
		}
		if strings.EqualFold(role, user) {
			return true
		}
		for _, memberRole := range ctx.UserRoleMembership[user] {
			if strings.EqualFold(strings.TrimSpace(memberRole), role) {
				return true
			}
		}
	}
	return false
}

// ClassifyReport assigns a report_class for dashboard filtering.
// The command performed decides the class, so a superuser's DDL is still
// reported as a schema change. Privileged is the fallback for activity that is
// neither a schema change nor a role change (reads, writes, misc).
func ClassifyReport(event pgaudit.PgauditEvent, ctx PrivilegedContext) string {
	if class := commandClass(event); class != "" {
		return class
	}
	if IsPrivileged(event.User, ctx) {
		return ReportClassPrivileged
	}
	return ""
}

// ClassifyAndApply sets the independent classification fields on the event.
// ActivityClass and IsPrivileged are orthogonal; ReportClass is derived from
// them for backward compatibility.
func ClassifyAndApply(event *pgaudit.PgauditEvent, ctx PrivilegedContext) {
	if event == nil {
		return
	}
	event.ActivityClass = commandClass(*event)
	event.IsPrivileged = IsPrivileged(event.User, ctx)
	event.ReportClass = ClassifyReport(*event, ctx)
}

// IsReportable reports whether an event belongs to at least one dashboard
// report: Privileged Activity, Role Changes, or Schema Changes.
// Classification fields (or legacy ReportClass) must already be set.
func IsReportable(event pgaudit.PgauditEvent) bool {
	activityClass, isPrivileged := DeriveStoredClassification(event)
	if isPrivileged {
		return true
	}
	switch activityClass {
	case ReportClassRoleChange, ReportClassSchemaChange:
		return true
	default:
		return false
	}
}

// DeriveStoredClassification returns the values to persist for an event.
//
// It tolerates three producers: a current collector that sets ActivityClass and
// IsPrivileged directly, an older collector that only set ReportClass, and a
// stored row being reclassified by the backfill. For the latter two, a legacy
// ReportClass of role_change or schema_change is itself the recorded activity,
// and a legacy ReportClass of privileged is the recorded fact that the user was
// privileged (the activity is then recomputed from the command).
func DeriveStoredClassification(event pgaudit.PgauditEvent) (activityClass string, isPrivileged bool) {
	activityClass = strings.TrimSpace(event.ActivityClass)
	if activityClass == "" {
		switch strings.TrimSpace(event.ReportClass) {
		case ReportClassRoleChange, ReportClassSchemaChange:
			activityClass = strings.TrimSpace(event.ReportClass)
		default:
			activityClass = commandClass(event)
		}
	}
	isPrivileged = event.IsPrivileged ||
		strings.TrimSpace(event.ReportClass) == ReportClassPrivileged
	return activityClass, isPrivileged
}

const (
	ReportClassPrivileged   = "privileged"
	ReportClassRoleChange   = "role_change"
	ReportClassSchemaChange = "schema_change"
)

// roleChangeCommands and schemaChangeCommands hold normalized pgAudit command
// values (audit_substatement_detail.command). Matching is exact so that a DDL
// statement whose text merely mentions GRANT is not misread as a role change.
var (
	roleChangeCommands = map[string]struct{}{
		"GRANT":        {},
		"REVOKE":       {},
		"GRANT ROLE":   {},
		"REVOKE ROLE":  {},
		"CREATE ROLE":  {},
		"ALTER ROLE":   {},
		"DROP ROLE":    {},
		"CREATE USER":  {},
		"ALTER USER":   {},
		"DROP USER":    {},
		"CREATE GROUP": {},
		"ALTER GROUP":  {},
		"DROP GROUP":   {},
	}
	schemaChangeCommands = map[string]struct{}{
		"CREATE TABLE":              {},
		"CREATE TABLE AS":           {},
		"ALTER TABLE":               {},
		"DROP TABLE":                {},
		"CREATE INDEX":              {},
		"ALTER INDEX":               {},
		"DROP INDEX":                {},
		"CREATE SCHEMA":             {},
		"ALTER SCHEMA":              {},
		"DROP SCHEMA":               {},
		"CREATE VIEW":               {},
		"ALTER VIEW":                {},
		"DROP VIEW":                 {},
		"CREATE MATERIALIZED VIEW":  {},
		"ALTER MATERIALIZED VIEW":   {},
		"DROP MATERIALIZED VIEW":    {},
		"REFRESH MATERIALIZED VIEW": {},
		"CREATE SEQUENCE":           {},
		"ALTER SEQUENCE":            {},
		"DROP SEQUENCE":             {},
	}
)

// maxCommandWords is the longest supported command phrase, e.g.
// "REFRESH MATERIALIZED VIEW".
const maxCommandWords = 3

// IsRoleChange reports whether the event's command manages roles or privileges.
func IsRoleChange(event pgaudit.PgauditEvent) bool {
	return commandClass(event) == ReportClassRoleChange
}

// IsSchemaChange reports whether the event's command changes schema objects.
func IsSchemaChange(event pgaudit.PgauditEvent) bool {
	return commandClass(event) == ReportClassSchemaChange
}

// commandClass resolves the activity class from the normalized pgAudit command.
func commandClass(event pgaudit.PgauditEvent) string {
	cmd := NormalizeCommand(event.Action)
	if cmd == "" {
		cmd = leadingCommand(event.Statement)
	}
	if cmd == "" {
		return ""
	}
	if _, ok := roleChangeCommands[cmd]; ok {
		return ReportClassRoleChange
	}
	if _, ok := schemaChangeCommands[cmd]; ok {
		return ReportClassSchemaChange
	}
	return ""
}

// NormalizeCommand upper-cases a pgAudit command and collapses inner whitespace.
func NormalizeCommand(raw string) string {
	return strings.Join(strings.Fields(strings.ToUpper(raw)), " ")
}

// leadingCommand extracts a known command phrase from the start of a statement.
// Only the leading words are considered, so tokens appearing later in the text
// cannot change the classification.
func leadingCommand(statement string) string {
	words := strings.Fields(strings.ToUpper(statement))
	if len(words) > maxCommandWords {
		words = words[:maxCommandWords]
	}
	for n := len(words); n > 0; n-- {
		candidate := strings.Join(words[:n], " ")
		if _, ok := roleChangeCommands[candidate]; ok {
			return candidate
		}
		if _, ok := schemaChangeCommands[candidate]; ok {
			return candidate
		}
	}
	return ""
}

// BuildSuperuserSet normalizes pg_roles.rolsuper query results into a lookup set.
func BuildSuperuserSet(users []string) map[string]struct{} {
	out := make(map[string]struct{}, len(users))
	for _, u := range users {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		out[u] = struct{}{}
	}
	return out
}
