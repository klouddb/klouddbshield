package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/klouddb/klouddbshield/pkg/pgaudit/pii"
)

type piiInventoryResponse struct {
	TargetID  string          `json:"target_id"`
	Available bool            `json:"available"`
	Message   string          `json:"message,omitempty"`
	Report    json.RawMessage `json:"report,omitempty"`
}

func (a *App) piiInventoryHandler(w http.ResponseWriter, r *http.Request) {
	targetID := strings.TrimSpace(r.URL.Query().Get("target_id"))
	if targetID == "" {
		http.Error(w, "target_id is required", http.StatusBadRequest)
		return
	}
	if a.Svc == nil {
		http.Error(w, "main database not initialized", http.StatusInternalServerError)
		return
	}
	raw, err := a.Svc.GetPIIReportJSON(r.Context(), targetID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	resp := piiInventoryResponse{TargetID: targetID}
	if len(raw) == 0 {
		resp.Available = false
		resp.Message = "No PII scanner report on main-server for this target. Run PII scanner first."
		writeJSON(w, http.StatusOK, resp)
		return
	}
	inv, err := pii.ParseReportJSON(raw)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !inv.Available() {
		resp.Available = false
		resp.Message = "PII scanner report has no columns for matching."
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp.Available = true
	resp.Report = json.RawMessage(raw)
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) collectorPiiInventoryHandler(w http.ResponseWriter, r *http.Request) {
	a.piiInventoryHandler(w, r)
}
