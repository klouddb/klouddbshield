package reportstore

import (
	"strings"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
)

// PgauditEventRow is the stored shape of a normalized PgAudit event.
type PgauditEventRow struct {
	ID                  string
	EventID             string
	TargetID            string
	Host                string
	Timestamp           string
	UserName            string
	ApplicationName     string
	DatabaseName        string
	DatabaseUnavailable int
	SessionID           string
	StatementID         int64
	SubstatementID      int64
	LogTime             string
	SessionLineNum      int64
	Action              string
	ObjectType          string
	ObjectName          string
	Statement           string
	ReportClass         string
	ActivityClass       string
	IsPrivileged        int
	IsPiiAccess         int
	PiiColumns          string
	ClassifierVersion   int
	PostgresMajor       int
	PgAuditVersion      string
	SyncedAt            string
}

// PgauditSyncStateRow tracks collector sync cursor and health for a target.
type PgauditSyncStateRow struct {
	TargetID                    string
	LastLogTime                 string
	LastSessionID               string
	LastSessionLineNum          int64
	LastSuccessfulCollectorSync string
	LastCollectedEventTimestamp string
	CollectorErrorState         string
	PostgresMajor               int
	PgAuditVersion              string
	ReadinessStatus             string
	LastAnalyzedLogTime         string // T_processed = MAX(pgaudit.log_event.log_time)
	LastSourceAuditTimestamp    string // T_source from csvlog tail probe
}

// PgauditApprovalRow stores approval workflow metadata for an event.
type PgauditApprovalRow struct {
	EventID   string
	Status    string
	TicketID  string
	Notes     string
	UpdatedAt string
	UpdatedBy string
}

// PgauditClassifierVersion is bumped whenever the persisted classification
// rules change. Rows below this version are recalculated by the backfill.
const PgauditClassifierVersion = 1

// PgauditEventFromModel maps the canonical domain model to a storage row.
// Classification is derived here rather than trusted verbatim, so events from
// older collectors that only set ReportClass are stored correctly.
func PgauditEventFromModel(ev pgaudit.PgauditEvent, id, syncedAt string) PgauditEventRow {
	dbUnavailable := 0
	if ev.DatabaseUnavailable {
		dbUnavailable = 1
	}
	activityClass, privileged := analyze.DeriveStoredClassification(ev)
	isPrivileged := 0
	if privileged {
		isPrivileged = 1
	}
	isPii := 0
	if ev.IsPiiAccess {
		isPii = 1
	}
	ts := ""
	if !ev.Timestamp.IsZero() {
		ts = ev.Timestamp.UTC().Format(time.RFC3339)
	}
	logTime := ""
	if !ev.LogTime.IsZero() {
		logTime = ev.LogTime.UTC().Format(time.RFC3339)
	}
	return PgauditEventRow{
		ID:                  id,
		EventID:             strings.TrimSpace(ev.EventID),
		TargetID:            strings.TrimSpace(ev.TargetID),
		Host:                strings.TrimSpace(ev.Host),
		Timestamp:           ts,
		UserName:            strings.TrimSpace(ev.User),
		ApplicationName:     strings.TrimSpace(ev.ApplicationName),
		DatabaseName:        strings.TrimSpace(ev.Database),
		DatabaseUnavailable: dbUnavailable,
		SessionID:           strings.TrimSpace(ev.SessionID),
		StatementID:         ev.StatementID,
		SubstatementID:      ev.SubstatementID,
		LogTime:             logTime,
		SessionLineNum:      ev.SessionLineNum,
		Action:              strings.TrimSpace(ev.Action),
		ObjectType:          strings.TrimSpace(ev.ObjectType),
		ObjectName:          strings.TrimSpace(ev.Object),
		Statement:           strings.TrimSpace(ev.Statement),
		ReportClass:         strings.TrimSpace(ev.ReportClass),
		ActivityClass:       activityClass,
		IsPrivileged:        isPrivileged,
		IsPiiAccess:         isPii,
		PiiColumns:          strings.TrimSpace(ev.PiiColumns),
		ClassifierVersion:   PgauditClassifierVersion,
		PostgresMajor:       ev.PostgresMajor,
		PgAuditVersion:      strings.TrimSpace(ev.PgAuditVersion),
		SyncedAt:            syncedAt,
	}
}

// PgauditEventToModel maps a storage row back to the canonical domain model.
func PgauditEventToModel(row PgauditEventRow) pgaudit.PgauditEvent {
	ts, _ := time.Parse(time.RFC3339, row.Timestamp)
	logTime, _ := time.Parse(time.RFC3339, row.LogTime)
	return pgaudit.PgauditEvent{
		EventID:             row.EventID,
		Timestamp:           ts,
		Host:                row.Host,
		TargetID:            row.TargetID,
		PostgresMajor:       row.PostgresMajor,
		PgAuditVersion:      row.PgAuditVersion,
		User:                row.UserName,
		ApplicationName:     row.ApplicationName,
		Database:            row.DatabaseName,
		DatabaseUnavailable: row.DatabaseUnavailable != 0,
		SessionID:           row.SessionID,
		StatementID:         row.StatementID,
		SubstatementID:      row.SubstatementID,
		LogTime:             logTime,
		SessionLineNum:      row.SessionLineNum,
		Action:              row.Action,
		ObjectType:          row.ObjectType,
		Object:              row.ObjectName,
		Statement:           row.Statement,
		ActivityClass:       row.ActivityClass,
		IsPrivileged:        row.IsPrivileged != 0,
		IsPiiAccess:         row.IsPiiAccess != 0,
		PiiColumns:          row.PiiColumns,
		ReportClass:         row.ReportClass,
	}
}
