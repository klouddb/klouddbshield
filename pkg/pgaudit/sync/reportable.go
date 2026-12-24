package sync

import (
	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
)

// FilterStoredCompacts returns compact events for main-server persistence
// (classic reportable rows plus PII access when inventory matched).
func FilterStoredCompacts(events []pgaudit.PgauditEvent) []pgaudit.CompactReportEvent {
	if len(events) == 0 {
		return nil
	}
	out := make([]pgaudit.CompactReportEvent, 0, len(events))
	for _, ev := range events {
		if !analyze.ShouldPersist(ev) {
			continue
		}
		activity, privileged := analyze.DeriveStoredClassification(ev)
		ev.ActivityClass = activity
		ev.IsPrivileged = privileged
		if ev.IsPiiAccess {
			ev.ReportClass = pgaudit.ReportClassPiiAccess
		} else {
			ev.ReportClass = pgaudit.DeriveLegacyReportClass(activity, privileged)
		}
		out = append(out, pgaudit.ToCompactReportEvent(ev))
	}
	return out
}

// FilterReportableCompacts returns compact wire events for dashboard reports
// only. Source events that are neither privileged nor role/schema changes are
// dropped. Callers must still advance the source cursor past the full batch.
func FilterReportableCompacts(events []pgaudit.PgauditEvent) []pgaudit.CompactReportEvent {
	if len(events) == 0 {
		return nil
	}
	out := make([]pgaudit.CompactReportEvent, 0, len(events))
	for _, ev := range events {
		if !analyze.IsReportable(ev) {
			continue
		}
		// Ensure classification fields used by compact storage are explicit.
		activity, privileged := analyze.DeriveStoredClassification(ev)
		ev.ActivityClass = activity
		ev.IsPrivileged = privileged
		ev.ReportClass = pgaudit.DeriveLegacyReportClass(activity, privileged)
		out = append(out, pgaudit.ToCompactReportEvent(ev))
	}
	return out
}

// CompactEventsToModels expands compact events for persistence helpers that
// still accept PgauditEvent.
func CompactEventsToModels(events []pgaudit.CompactReportEvent) []pgaudit.PgauditEvent {
	if len(events) == 0 {
		return nil
	}
	out := make([]pgaudit.PgauditEvent, 0, len(events))
	for _, c := range events {
		out = append(out, c.ToPgauditEvent())
	}
	return out
}

// FilterReportableModels keeps only reportable events and strips them to the
// compact field set (lineage/version cleared). Used for v1 ingest defense-in-depth.
func FilterReportableModels(events []pgaudit.PgauditEvent) []pgaudit.PgauditEvent {
	return CompactEventsToModels(FilterReportableCompacts(events))
}
