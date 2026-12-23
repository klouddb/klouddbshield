package daily

import (
	"sort"
	"strings"

	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
)

// DailySummaryDelta is one IST-day increment for pgaudit_daily_summaries.
type DailySummaryDelta struct {
	SummaryDate       string
	EventCount        int
	PrivilegedCount   int
	RoleChangeCount   int
	SchemaChangeCount int
	PiiAccessCount    int
}

// DailyActionDelta is one IST-day action increment.
type DailyActionDelta struct {
	SummaryDate string
	ReportClass string
	Action      string
	Count       int
}

// DailyUserDelta is one IST-day user increment (optionally per action).
type DailyUserDelta struct {
	SummaryDate string
	ReportClass string
	UserName    string
	Action      string
	Count       int
}

// DailyDeltas is the collector-side aggregation result for one ingest batch.
type DailyDeltas struct {
	Summaries []DailySummaryDelta
	Actions   []DailyActionDelta
	Users     []DailyUserDelta
}

type summaryKey string
type dimKey struct {
	date   string
	class  string
	name   string
	action string
}

// AggregateReportable rolls compact reportable events into IST daily summaries,
// per-class action counts, and capped per-class user counts.
func AggregateReportable(events []pgaudit.CompactReportEvent) DailyDeltas {
	summaries := map[summaryKey]*DailySummaryDelta{}
	actions := map[dimKey]int{}
	users := map[dimKey]int{}

	for _, ev := range events {
		model := ev.ToPgauditEvent()
		if !analyze.ShouldPersist(model) {
			continue
		}
		date := SummaryDateIST(ev.Timestamp)
		if date == "" {
			continue
		}
		activity, privileged := analyze.DeriveStoredClassification(model)
		s := summaries[summaryKey(date)]
		if s == nil {
			s = &DailySummaryDelta{SummaryDate: date}
			summaries[summaryKey(date)] = s
		}
		if analyze.IsReportable(model) {
			s.EventCount++
			if privileged {
				s.PrivilegedCount++
			}
			switch activity {
			case pgaudit.ActivityClassRoleChange:
				s.RoleChangeCount++
			case pgaudit.ActivityClassSchemaChange:
				s.SchemaChangeCount++
			}
		}
		if model.IsPiiAccess {
			s.PiiAccessCount++
		}

		user := strings.TrimSpace(ev.User)
		if user == "" {
			user = "(unknown)"
		}
		for _, rc := range reportClassesForEvent(ev) {
			act := actionForClass(rc, ev.Action, ev.Statement)
			if act != "" {
				actions[dimKey{date: date, class: rc, name: act}]++
			}
			users[dimKey{date: date, class: rc, name: user, action: act}]++
		}
	}

	out := DailyDeltas{}
	for _, s := range summaries {
		out.Summaries = append(out.Summaries, *s)
	}
	sort.Slice(out.Summaries, func(i, j int) bool {
		return out.Summaries[i].SummaryDate < out.Summaries[j].SummaryDate
	})
	for k, n := range actions {
		out.Actions = append(out.Actions, DailyActionDelta{
			SummaryDate: k.date, ReportClass: k.class, Action: k.name, Count: n,
		})
	}
	sort.Slice(out.Actions, func(i, j int) bool {
		if out.Actions[i].SummaryDate != out.Actions[j].SummaryDate {
			return out.Actions[i].SummaryDate < out.Actions[j].SummaryDate
		}
		if out.Actions[i].ReportClass != out.Actions[j].ReportClass {
			return out.Actions[i].ReportClass < out.Actions[j].ReportClass
		}
		return out.Actions[i].Action < out.Actions[j].Action
	})
	out.Users = capUsers(users, MaxUsersPerDay)
	return out
}

func capUsers(users map[dimKey]int, maxPerDay int) []DailyUserDelta {
	type userKey struct {
		date  string
		class string
		user  string
	}
	totals := map[userKey]int{}
	for k, n := range users {
		totals[userKey{date: k.date, class: k.class, user: k.name}] += n
	}
	type dayClass struct {
		date  string
		class string
	}
	ranked := map[dayClass][]userKey{}
	for uk := range totals {
		dc := dayClass{date: uk.date, class: uk.class}
		ranked[dc] = append(ranked[dc], uk)
	}
	kept := map[userKey]bool{}
	for _, list := range ranked {
		sort.Slice(list, func(i, j int) bool {
			if totals[list[i]] != totals[list[j]] {
				return totals[list[i]] > totals[list[j]]
			}
			return list[i].user < list[j].user
		})
		if len(list) > maxPerDay {
			list = list[:maxPerDay]
		}
		for _, uk := range list {
			kept[uk] = true
		}
	}
	var out []DailyUserDelta
	for k, n := range users {
		if !kept[userKey{date: k.date, class: k.class, user: k.name}] {
			continue
		}
		out = append(out, DailyUserDelta{
			SummaryDate: k.date, ReportClass: k.class, UserName: k.name, Action: k.action, Count: n,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SummaryDate != out[j].SummaryDate {
			return out[i].SummaryDate < out[j].SummaryDate
		}
		if out[i].ReportClass != out[j].ReportClass {
			return out[i].ReportClass < out[j].ReportClass
		}
		if out[i].UserName != out[j].UserName {
			return out[i].UserName < out[j].UserName
		}
		return out[i].Action < out[j].Action
	})
	return out
}
