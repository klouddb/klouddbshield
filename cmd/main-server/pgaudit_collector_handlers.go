package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
)

func (a *App) pgauditSyncStateHandler(w http.ResponseWriter, r *http.Request) {
	targetID := strings.TrimSpace(r.URL.Query().Get("target_id"))
	if targetID == "" {
		http.Error(w, "target_id is required", http.StatusBadRequest)
		return
	}
	if a.Svc == nil {
		http.Error(w, "main database not initialized", http.StatusInternalServerError)
		return
	}

	state, err := a.Svc.GetPgauditSyncState(r.Context(), targetID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	resp := PgauditSyncStateView{TargetID: targetID}
	if state != nil {
		resp = PgauditSyncStateView{
			TargetID:                    state.TargetID,
			LastLogTime:                 state.LastLogTime,
			LastSessionID:               state.LastSessionID,
			LastSessionLineNum:          state.LastSessionLineNum,
			LastSuccessfulCollectorSync: state.LastSuccessfulCollectorSync,
			LastCollectedEventTimestamp: state.LastCollectedEventTimestamp,
			CollectorErrorState:         state.CollectorErrorState,
			PostgresMajor:               state.PostgresMajor,
			PgAuditVersion:              state.PgAuditVersion,
			ReadinessStatus:             state.ReadinessStatus,
			LastAnalyzedLogTime:         state.LastAnalyzedLogTime,
			LastSourceAuditTimestamp:    state.LastSourceAuditTimestamp,
		}
	} else {
		zero := sync.ZeroCursor()
		resp.LastLogTime = zero.LogTime.UTC().Format(time.RFC3339)
		resp.LastSessionID = zero.SessionID
		resp.LastSessionLineNum = zero.SessionLineNum
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
