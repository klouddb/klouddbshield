package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/gorilla/mux"

	mainserversvc "github.com/klouddb/klouddbshield/pkg/mainserver/service"
	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
	"github.com/klouddb/klouddbshield/pkg/reportstore"
)

func (a *App) pgauditSummaryHandler(w http.ResponseWriter, r *http.Request) {
	svc := a.Svc
	if svc == nil {
		writeJSON(w, http.StatusOK, mainserversvc.PgauditSummaryResponse{
			Available: false,
			Message:   "Database not configured",
		})
		return
	}
	q := r.URL.Query()
	resp, err := svc.PgauditSummary(r.Context(), q.Get("host"), q.Get("from"), q.Get("to"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) pgauditReadinessHandler(w http.ResponseWriter, r *http.Request) {
	svc := a.Svc
	if svc == nil {
		writeJSON(w, http.StatusOK, mainserversvc.PgauditReadinessResponse{
			Available: false,
			Message:   "Database not configured",
		})
		return
	}
	resp, err := svc.PgauditReadiness(r.Context(), r.URL.Query().Get("host"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func parsePgauditListQuery(r *http.Request) mainserversvc.PgauditListFilter {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	pageSize, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
	return mainserversvc.PgauditListFilter{
		Host:        r.URL.Query().Get("host"),
		User:        r.URL.Query().Get("user"),
		Action:      r.URL.Query().Get("action"),
		Database:    r.URL.Query().Get("database"),
		Object:      r.URL.Query().Get("object"),
		ReportClass: r.URL.Query().Get("report_class"),
		From:        r.URL.Query().Get("from"),
		To:          r.URL.Query().Get("to"),
		Search:      r.URL.Query().Get("search"),
		Sort:        r.URL.Query().Get("sort"),
		Order:       r.URL.Query().Get("order"),
		Page:        page,
		PageSize:    pageSize,
	}
}

func (a *App) pgauditEventsHandler(w http.ResponseWriter, r *http.Request, defaultReportClass string) {
	svc := a.Svc
	if svc == nil {
		writeJSON(w, http.StatusServiceUnavailable, mainserversvc.PgauditEventsResponse{
			Available: false,
			Message:   "Database not configured",
		})
		return
	}
	listFilter := parsePgauditListQuery(r)
	if strings.TrimSpace(listFilter.ReportClass) == "" && defaultReportClass != "" {
		listFilter.ReportClass = defaultReportClass
	}
	filter, err := mainserversvc.ParsePgauditListFilter(listFilter)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := svc.PgauditEvents(r.Context(), filter)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !resp.Available {
		writeJSON(w, http.StatusServiceUnavailable, resp)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) pgauditPrivilegedActivityHandler(w http.ResponseWriter, r *http.Request) {
	a.pgauditEventsHandler(w, r, pgaudit.ReportClassPrivileged)
}

func (a *App) pgauditRoleChangesHandler(w http.ResponseWriter, r *http.Request) {
	a.pgauditEventsHandler(w, r, pgaudit.ReportClassRoleChange)
}

func (a *App) pgauditSchemaChangesHandler(w http.ResponseWriter, r *http.Request) {
	a.pgauditEventsHandler(w, r, pgaudit.ReportClassSchemaChange)
}

func (a *App) pgauditReportHandler(w http.ResponseWriter, r *http.Request) {
	svc := a.Svc
	if svc == nil {
		writeJSON(w, http.StatusOK, mainserversvc.PgauditDailyReportResponse{
			Available: false,
			Message:   "Database not configured",
		})
		return
	}
	q := r.URL.Query()
	detailsPage, _ := strconv.Atoi(q.Get("details_page"))
	detailsPageSize, _ := strconv.Atoi(q.Get("details_page_size"))
	resp, err := svc.PgauditDailyReport(r.Context(), mainserversvc.PgauditDailyReportFilter{
		Host:            q.Get("host"),
		ReportClass:     q.Get("report_class"),
		From:            q.Get("from"),
		To:              q.Get("to"),
		DetailsPage:     detailsPage,
		DetailsPageSize: detailsPageSize,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) pgauditDailyApprovalPutHandler(w http.ResponseWriter, r *http.Request) {
	svc := a.Svc
	if svc == nil {
		http.Error(w, "database not configured", http.StatusServiceUnavailable)
		return
	}
	var req mainserversvc.PgauditDailyApprovalPutRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	resp, err := svc.PutPgauditDailyApproval(r.Context(), req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) pgauditDrillDownHandler(w http.ResponseWriter, r *http.Request) {
	svc := a.Svc
	if svc == nil {
		http.Error(w, "database not configured", http.StatusServiceUnavailable)
		return
	}
	q := r.URL.Query()
	resp, err := svc.PgauditDrillDown(r.Context(), q.Get("report_class"), q.Get("date"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) pgauditSettingsGetHandler(w http.ResponseWriter, r *http.Request) {
	svc := a.Svc
	if svc == nil {
		writeJSON(w, http.StatusOK, reportstore.PgauditSettings{Timezone: pgauditdaily.DefaultTimezoneName})
		return
	}
	settings, err := svc.GetPgauditSettings(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

func (a *App) pgauditSettingsPutHandler(w http.ResponseWriter, r *http.Request) {
	svc := a.Svc
	if svc == nil {
		http.Error(w, "database not configured", http.StatusServiceUnavailable)
		return
	}
	var req reportstore.PgauditSettings
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	settings, err := svc.PutPgauditSettings(r.Context(), req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, settings)
}

func (a *App) pgauditApprovalPutHandler(w http.ResponseWriter, r *http.Request) {
	svc := a.Svc
	if svc == nil {
		http.Error(w, "database not configured", http.StatusServiceUnavailable)
		return
	}
	eventID := strings.TrimSpace(mux.Vars(r)["eventId"])
	if eventID == "" {
		http.Error(w, "event_id is required", http.StatusBadRequest)
		return
	}
	var req mainserversvc.PgauditApprovalPutRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	resp, err := svc.PutPgauditApproval(r.Context(), eventID, req)
	if err != nil {
		if errors.Is(err, mainserversvc.ErrPgauditEventNotFound) {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
