package daily

// DailySummaryIngest is one IST-day count bucket on the v4 wire.
type DailySummaryIngest struct {
	SummaryDate       string `json:"summary_date"`
	EventCount        int    `json:"event_count"`
	PrivilegedCount   int    `json:"privileged_count"`
	RoleChangeCount   int    `json:"role_change_count"`
	SchemaChangeCount int    `json:"schema_change_count"`
	PiiAccessCount    int    `json:"pii_access_count"`
}

// DailyActionIngest is one action count for a report class on an IST day.
type DailyActionIngest struct {
	SummaryDate string `json:"summary_date"`
	ReportClass string `json:"report_class"`
	Action      string `json:"action"`
	Count       int    `json:"count"`
}

// DailyUserIngest is one user count for a report class on an IST day.
type DailyUserIngest struct {
	SummaryDate string `json:"summary_date"`
	ReportClass string `json:"report_class"`
	UserName    string `json:"user_name"`
	Action      string `json:"action,omitempty"`
	Count       int    `json:"count"`
}

// DailyRollups is the v4 collector payload (no per-event rows).
type DailyRollups struct {
	Summaries []DailySummaryIngest `json:"summaries"`
	Actions   []DailyActionIngest  `json:"actions"`
	Users     []DailyUserIngest    `json:"users"`
}

// IngestFromDeltas maps internal aggregation to the v4 wire DTO.
func IngestFromDeltas(d DailyDeltas) DailyRollups {
	out := DailyRollups{
		Summaries: make([]DailySummaryIngest, 0, len(d.Summaries)),
		Actions:   make([]DailyActionIngest, 0, len(d.Actions)),
		Users:     make([]DailyUserIngest, 0, len(d.Users)),
	}
	for _, s := range d.Summaries {
		out.Summaries = append(out.Summaries, DailySummaryIngest(s))
	}
	for _, a := range d.Actions {
		out.Actions = append(out.Actions, DailyActionIngest(a))
	}
	for _, u := range d.Users {
		out.Users = append(out.Users, DailyUserIngest(u))
	}
	return out
}
