package daily

import (
	"strings"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
)

const MaxUsersPerDay = 20

// RoleReportActions are the role report dashboard actions (PDF allowlist).
var RoleReportActions = []string{"GRANT", "REVOKE", "CREATE ROLE", "ALTER ROLE", "DROP ROLE"}

// SchemaReportActions are the schema report dashboard actions (PDF allowlist).
var SchemaReportActions = []string{"ALTER TABLE", "CREATE TABLE", "DROP TABLE", "CREATE INDEX"}

func NormalizeRoleAction(action, statement string) string {
	cmd := analyze.NormalizeCommand(action)
	if cmd == "" {
		cmd = leadingWords(statement, 3)
	}
	switch cmd {
	case "GRANT", "GRANT ROLE":
		return "GRANT"
	case "REVOKE", "REVOKE ROLE":
		return "REVOKE"
	case "CREATE ROLE", "CREATE USER", "CREATE GROUP":
		return "CREATE ROLE"
	case "ALTER ROLE", "ALTER USER", "ALTER GROUP":
		return "ALTER ROLE"
	case "DROP ROLE", "DROP USER", "DROP GROUP":
		return "DROP ROLE"
	default:
		return ""
	}
}

func NormalizeSchemaAction(action, statement string) string {
	cmd := analyze.NormalizeCommand(action)
	if cmd == "" {
		cmd = leadingWords(statement, 3)
	}
	switch cmd {
	case "ALTER TABLE":
		return "ALTER TABLE"
	case "CREATE TABLE", "CREATE TABLE AS":
		return "CREATE TABLE"
	case "DROP TABLE":
		return "DROP TABLE"
	case "CREATE INDEX":
		return "CREATE INDEX"
	default:
		return ""
	}
}

func NormalizePrivilegedAction(action, statement string) string {
	cmd := analyze.NormalizeCommand(action)
	if cmd == "" {
		cmd = leadingWords(statement, 3)
	}
	if cmd == "" {
		return "(other)"
	}
	return cmd
}

func leadingWords(statement string, n int) string {
	words := strings.Fields(strings.ToUpper(statement))
	if len(words) == 0 {
		return ""
	}
	if len(words) > n {
		words = words[:n]
	}
	return strings.Join(words, " ")
}

func reportClassesForEvent(ev pgaudit.CompactReportEvent) []string {
	model := ev.ToPgauditEvent()
	activity, privileged := analyze.DeriveStoredClassification(model)
	var out []string
	if privileged {
		out = append(out, pgaudit.ReportClassPrivileged)
	}
	switch activity {
	case pgaudit.ActivityClassRoleChange:
		out = append(out, pgaudit.ReportClassRoleChange)
	case pgaudit.ActivityClassSchemaChange:
		out = append(out, pgaudit.ReportClassSchemaChange)
	}
	if model.IsPiiAccess {
		out = append(out, pgaudit.ReportClassPiiAccess)
	}
	return out
}

// PiiReportActions groups PII access events on the dashboard.
var PiiReportActions = []string{"SELECT", "READ", "COPY", "UPDATE"}

func NormalizePiiAction(action, statement string) string {
	cmd := analyze.NormalizeCommand(action)
	if cmd == "" {
		cmd = leadingWords(statement, 2)
	}
	u := strings.ToUpper(cmd)
	switch {
	case strings.Contains(u, "SELECT") || strings.Contains(u, "READ"):
		return "SELECT"
	case strings.Contains(u, "COPY"):
		return "COPY"
	case strings.Contains(u, "UPDATE"):
		return "UPDATE"
	default:
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(statement)), "SELECT") {
			return "SELECT"
		}
		return "(access)"
	}
}

func actionForClass(reportClass, action, statement string) string {
	switch reportClass {
	case pgaudit.ReportClassRoleChange:
		return NormalizeRoleAction(action, statement)
	case pgaudit.ReportClassSchemaChange:
		return NormalizeSchemaAction(action, statement)
	case pgaudit.ReportClassPrivileged:
		return NormalizePrivilegedAction(action, statement)
	case pgaudit.ReportClassPiiAccess:
		return NormalizePiiAction(action, statement)
	default:
		return ""
	}
}
