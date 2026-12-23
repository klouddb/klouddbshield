package pgaudit

import (
	"strings"
	"time"
)

// PgauditEvent is the normalized audit event used internally by the collector
// (fetch, classify, cursor, event_id). Main-server ingest prefers
// CompactReportEvent for storage; dashboard APIs still map to this shape.
type PgauditEvent struct {
	EventID   string
	Timestamp time.Time // UTC normalized event time for APIs and filtering

	Host     string
	TargetID string

	PostgresMajor  int
	PgAuditVersion string

	User                string
	ApplicationName     string
	Database            string
	DatabaseUnavailable bool

	SessionID      string
	StatementID    int64
	SubstatementID int64
	LogTime        time.Time // from log_event — composite cursor component
	SessionLineNum int64     // from log_event — composite cursor component

	Action     string
	ObjectType string
	Object     string
	Statement  string

	// ActivityClass is what the statement did (schema_change, role_change, or
	// empty). IsPrivileged is whether the user was privileged. They are
	// independent: a superuser's CREATE TABLE is both a schema change and
	// privileged activity.
	ActivityClass string
	IsPrivileged  bool
	IsPiiAccess   bool
	PiiColumns    string // matched schema.table.column list for dashboard

	// ReportClass is the legacy single-value classification, kept so existing
	// readers keep working. Prefer ActivityClass and IsPrivileged.
	ReportClass string
}

// CompactReportEvent is the collector → main-server ingest DTO for dashboard
// reportable events only. It deliberately omits cursor lineage and version
// metadata that belong on sync_state or stay collector-internal.
type CompactReportEvent struct {
	EventID             string    `json:"event_id"`
	TargetID            string    `json:"target_id"`
	Timestamp           time.Time `json:"timestamp"`
	User                string    `json:"user"`
	Host                string    `json:"host"`
	Database            string    `json:"database"`
	DatabaseUnavailable bool      `json:"database_unavailable"`
	Action              string    `json:"action"`
	Object              string    `json:"object"`
	Statement           string    `json:"statement"`
	ActivityClass       string    `json:"activity_class"`
	IsPrivileged        bool      `json:"is_privileged"`
	IsPiiAccess         bool      `json:"is_pii_access"`
	PiiColumns          string    `json:"pii_columns,omitempty"`
}

// ToCompactReportEvent maps a classified internal event to the compact wire/storage shape.
// Actor remains User (from pgaudit.session.user_name). Lineage fields are dropped.
func ToCompactReportEvent(ev PgauditEvent) CompactReportEvent {
	return CompactReportEvent{
		EventID:             strings.TrimSpace(ev.EventID),
		TargetID:            strings.TrimSpace(ev.TargetID),
		Timestamp:           ev.Timestamp.UTC(),
		User:                strings.TrimSpace(ev.User),
		Host:                strings.TrimSpace(ev.Host),
		Database:            strings.TrimSpace(ev.Database),
		DatabaseUnavailable: ev.DatabaseUnavailable,
		Action:              strings.TrimSpace(ev.Action),
		Object:              strings.TrimSpace(ev.Object),
		Statement:           strings.TrimSpace(ev.Statement),
		ActivityClass:       strings.TrimSpace(ev.ActivityClass),
		IsPrivileged:        ev.IsPrivileged,
		IsPiiAccess:         ev.IsPiiAccess,
		PiiColumns:          strings.TrimSpace(ev.PiiColumns),
	}
}

// ToPgauditEvent expands a compact event for persistence and API mapping.
// Omitted lineage/version fields remain zero values.
func (c CompactReportEvent) ToPgauditEvent() PgauditEvent {
	activity := strings.TrimSpace(c.ActivityClass)
	ev := PgauditEvent{
		EventID:             strings.TrimSpace(c.EventID),
		TargetID:            strings.TrimSpace(c.TargetID),
		Timestamp:           c.Timestamp.UTC(),
		User:                strings.TrimSpace(c.User),
		Host:                strings.TrimSpace(c.Host),
		Database:            strings.TrimSpace(c.Database),
		DatabaseUnavailable: c.DatabaseUnavailable,
		Action:              strings.TrimSpace(c.Action),
		Object:              strings.TrimSpace(c.Object),
		Statement:           strings.TrimSpace(c.Statement),
		ActivityClass:       activity,
		IsPrivileged:        c.IsPrivileged,
		IsPiiAccess:         c.IsPiiAccess,
		PiiColumns:          strings.TrimSpace(c.PiiColumns),
		ReportClass:         DeriveLegacyReportClass(activity, c.IsPrivileged),
	}
	if c.IsPiiAccess {
		ev.ReportClass = ReportClassPiiAccess
	}
	return ev
}

// DeriveLegacyReportClass preserves activity-first then privileged fallback.
func DeriveLegacyReportClass(activityClass string, isPrivileged bool) string {
	activityClass = strings.TrimSpace(activityClass)
	if activityClass == ActivityClassRoleChange || activityClass == ActivityClassSchemaChange {
		return activityClass
	}
	if isPrivileged {
		return ReportClassPrivileged
	}
	return ""
}
