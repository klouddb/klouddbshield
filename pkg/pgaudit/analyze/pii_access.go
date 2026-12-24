package analyze

import (
	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/pii"
)

// ApplyPiiAccess marks events that touch PII-scanner inventory columns.
func ApplyPiiAccess(event *pgaudit.PgauditEvent, inv pii.Inventory) {
	if event == nil || !inv.Available() {
		return
	}
	res := pii.MatchStatement(pii.MatchInput{
		Action:     event.Action,
		Statement:  event.Statement,
		Object:     event.Object,
		ObjectType: event.ObjectType,
	}, inv)
	if !res.Matched {
		return
	}
	event.IsPiiAccess = true
	event.PiiColumns = pii.FormatColumnsForStorage(res.Columns)
	if event.Object == "" {
		event.Object = pii.PrimaryObject("", res)
	}
}

// ShouldPersist reports whether an event should be stored on main-server.
func ShouldPersist(event pgaudit.PgauditEvent) bool {
	return IsReportable(event) || event.IsPiiAccess
}
