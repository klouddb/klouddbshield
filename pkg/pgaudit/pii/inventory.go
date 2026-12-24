package pii

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Column is one PII-marked table column from a PII scanner report.
type Column struct {
	Table  string
	Column string
	Label  string
}

// Inventory is the PII column list for one target used during PgAudit sync.
type Inventory struct {
	TargetID string
	Columns  []Column
}

// ParseReportJSON decodes runs.pii_report_json (piiscanner ToReportJSON shape).
func ParseReportJSON(raw []byte) (Inventory, error) {
	var inv Inventory
	if len(raw) == 0 {
		return inv, nil
	}
	var root map[string]interface{}
	if err := json.Unmarshal(raw, &root); err != nil {
		return inv, fmt.Errorf("parse pii report: %w", err)
	}
	inv.Columns = append(inv.Columns, extractTableColumns(root["high_confidence"])...)
	inv.Columns = append(inv.Columns, extractTableColumns(root["meta"])...)
	return inv, nil
}

func extractTableColumns(block interface{}) []Column {
	m, _ := block.(map[string]interface{})
	if m == nil {
		return nil
	}
	cols, _ := m["columns"].([]interface{})
	rows, _ := m["rows"].([]interface{})
	if len(cols) < 2 || len(rows) == 0 {
		return nil
	}
	tableIdx, colIdx, labelIdx := 0, 1, -1
	for i, c := range cols {
		name := strings.ToLower(fmt.Sprint(c))
		switch name {
		case "table":
			tableIdx = i
		case "column":
			colIdx = i
		case "label":
			labelIdx = i
		}
	}
	var out []Column
	for _, r := range rows {
		row, _ := r.([]interface{})
		if len(row) <= colIdx {
			continue
		}
		table := strings.TrimSpace(fmt.Sprint(row[tableIdx]))
		column := strings.TrimSpace(fmt.Sprint(row[colIdx]))
		if table == "" || column == "" {
			continue
		}
		label := ""
		if labelIdx >= 0 && len(row) > labelIdx {
			label = strings.TrimSpace(fmt.Sprint(row[labelIdx]))
		}
		out = append(out, Column{Table: table, Column: column, Label: label})
	}
	return out
}

// Available reports whether any PII columns were loaded.
func (inv Inventory) Available() bool {
	return len(inv.Columns) > 0
}
