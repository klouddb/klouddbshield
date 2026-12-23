package mainserverclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/klouddb/klouddbshield/pkg/pgaudit/pii"
)

// PiiInventoryResponse is GET /api/collector/pii-inventory.
type PiiInventoryResponse struct {
	TargetID  string          `json:"target_id"`
	Available bool            `json:"available"`
	Message   string          `json:"message,omitempty"`
	Report    json.RawMessage `json:"report,omitempty"`
}

// GetPiiInventoryForTarget loads PII scanner inventory from main-server for PgAudit matching.
func (c *Client) GetPiiInventoryForTarget(ctx context.Context, targetID string) (pii.Inventory, error) {
	targetID = strings.TrimSpace(targetID)
	if targetID == "" {
		return pii.Inventory{}, fmt.Errorf("target_id is required")
	}
	u, err := url.Parse(c.baseURL + "/api/collector/pii-inventory")
	if err != nil {
		return pii.Inventory{}, err
	}
	q := u.Query()
	q.Set("target_id", targetID)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return pii.Inventory{}, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return pii.Inventory{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusNoContent {
		return pii.Inventory{TargetID: targetID}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return pii.Inventory{}, fmt.Errorf("GET /api/collector/pii-inventory: HTTP %d (%s)",
			resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out PiiInventoryResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return pii.Inventory{}, err
	}
	if !out.Available || len(out.Report) == 0 {
		return pii.Inventory{TargetID: targetID}, nil
	}
	inv, err := pii.ParseReportJSON(out.Report)
	if err != nil {
		return pii.Inventory{}, err
	}
	inv.TargetID = targetID
	return inv, nil
}
