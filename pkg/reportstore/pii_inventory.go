package reportstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// GetPIIReportJSONForTarget returns pii_report_json bytes for the latest PII scan on a target.
func GetPIIReportJSONForTarget(ctx context.Context, db *sql.DB, targetID string) ([]byte, error) {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return nil, fmt.Errorf("target_id is required")
	}
	row, err := GetLatestRunWithPII(ctx, db, targetID)
	if err != nil {
		return nil, err
	}
	if row == nil || len(row.PiiReport) == 0 {
		return nil, nil
	}
	return json.Marshal(row.PiiReport)
}
