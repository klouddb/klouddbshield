package pgaudit

import "time"

// Approval status constants for Story 6+ approval UI/API.
// Story 1 defines values only; no approval mutation logic is implemented here.
const (
	ApprovalStatusApproved    = "approved"
	ApprovalStatusPending     = "pending"
	ApprovalStatusNotRequired = "not_required"
)

// Report class constants for normalized events and API filters.
const (
	ReportClassPrivileged   = "privileged"
	ReportClassRoleChange   = "role_change"
	ReportClassSchemaChange = "schema_change"
	ReportClassPiiAccess    = "pii_access"
)

// Activity class constants describe what a statement did, independent of who
// ran it. Values match the report class strings so the API filter contract is
// unchanged.
const (
	ActivityClassRoleChange   = ReportClassRoleChange
	ActivityClassSchemaChange = ReportClassSchemaChange
)

// CollectionHealth summarizes best-effort PgAudit telemetry state for a target.
// KloudDB Shield does not guarantee lossless or transactional audit capture.
type CollectionHealth struct {
	LastAnalyzerActivity        *time.Time
	LastAnalyzedLogTime         *time.Time
	LastSuccessfulCollectorSync *time.Time
	LastCollectedEventTimestamp *time.Time
	CollectorErrorState         string
	AnalyzerErrorState          string
	ReadinessStatus             ReadinessStatus
}

// BestEffortTelemetryNote documents collection limitations for APIs and README consumers.
const BestEffortTelemetryNote = "PgAudit collection is best-effort audit telemetry. " +
	"Completeness depends on PostgreSQL logging, pgAudit settings, CSV log availability, " +
	"external pgaudit_analyze processing, collector sync health, and main-server ingest availability."
