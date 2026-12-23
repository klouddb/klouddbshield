package sync

import (
	"context"
	"database/sql"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
)

// SourceAuditProbeResult is the lightweight T_source probe outcome.
type SourceAuditProbeResult struct {
	Timestamp *time.Time
	Error     string
}

type csvLogCandidate struct {
	Path    string
	ModTime time.Time
	Size    int64
}

// ProbeSourceAuditTimestamp obtains T_source by reading only a small tail of the
// current (or newest non-empty) PostgreSQL csvlog file via SQL helpers. It does
// not scan historical CSV contents.
func ProbeSourceAuditTimestamp(ctx context.Context, db *sql.DB) SourceAuditProbeResult {
	if db == nil {
		return SourceAuditProbeResult{Error: "database connection is required"}
	}

	candidates, err := listCSVLogCandidates(ctx, db)
	if err != nil {
		return SourceAuditProbeResult{Error: err.Error()}
	}
	if len(candidates) == 0 {
		return SourceAuditProbeResult{Error: "no csvlog candidates found"}
	}

	var lastErr string
	for _, c := range candidates {
		if c.Size <= 0 {
			continue
		}
		tail, err := readCSVFileTail(ctx, db, c.Path, c.Size)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		ts, err := LatestTimestampFromCSVTail(tail)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		if ts != nil {
			return SourceAuditProbeResult{Timestamp: ts}
		}
		lastErr = "no complete csvlog timestamp in file tail"
	}
	if lastErr == "" {
		lastErr = "csvlog candidates were empty or unreadable"
	}
	return SourceAuditProbeResult{Error: lastErr}
}

func listCSVLogCandidates(ctx context.Context, db *sql.DB) ([]csvLogCandidate, error) {
	seen := map[string]struct{}{}
	var out []csvLogCandidate

	addPath := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		size, mod, err := statServerFile(ctx, db, p)
		if err != nil {
			return
		}
		out = append(out, csvLogCandidate{Path: p, Size: size, ModTime: mod})
	}

	// Prefer the active csvlog, then the generic current logfile.
	if p, err := currentLogfile(ctx, db, "csvlog"); err == nil {
		addPath(p)
	}
	if p, err := currentLogfile(ctx, db, ""); err == nil {
		addPath(p)
	}

	// Rotation / empty current file: also consider a few newest *.csv names
	// under log_directory (metadata only — content is still tail-only).
	for _, p := range newestCSVPathsFromLogDir(ctx, db, 3) {
		addPath(p)
	}

	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].ModTime.Equal(out[j].ModTime) {
			return out[i].ModTime.After(out[j].ModTime)
		}
		return out[i].Size > out[j].Size
	})
	return out, nil
}

func currentLogfile(ctx context.Context, db *sql.DB, format string) (string, error) {
	var p sql.NullString
	var err error
	if strings.TrimSpace(format) == "" {
		err = db.QueryRowContext(ctx, `SELECT pg_current_logfile()`).Scan(&p)
	} else {
		err = db.QueryRowContext(ctx, `SELECT pg_current_logfile($1)`, format).Scan(&p)
	}
	if err != nil {
		return "", err
	}
	if !p.Valid || strings.TrimSpace(p.String) == "" {
		return "", fmt.Errorf("pg_current_logfile returned empty")
	}
	return strings.TrimSpace(p.String), nil
}

func newestCSVPathsFromLogDir(ctx context.Context, db *sql.DB, limit int) []string {
	if limit <= 0 {
		return nil
	}
	logDir := showSetting(ctx, db, "log_directory")
	if logDir == "" {
		return nil
	}
	// pg_ls_dir works for paths relative to the data directory.
	rows, err := db.QueryContext(ctx, `SELECT name FROM pg_ls_dir($1)`, logDir)
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()

	type named struct {
		path string
		mod  time.Time
		size int64
	}
	var files []named
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil
		}
		lower := strings.ToLower(name)
		if !strings.HasSuffix(lower, ".csv") {
			continue
		}
		full := path.Join(logDir, name)
		size, mod, err := statServerFile(ctx, db, full)
		if err != nil || size <= 0 {
			continue
		}
		files = append(files, named{path: full, mod: mod, size: size})
	}
	if err := rows.Err(); err != nil {
		return nil
	}
	sort.SliceStable(files, func(i, j int) bool {
		return files[i].mod.After(files[j].mod)
	})
	if len(files) > limit {
		files = files[:limit]
	}
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, f.path)
	}
	return out
}

func statServerFile(ctx context.Context, db *sql.DB, filePath string) (size int64, mod time.Time, err error) {
	var sizeNS sql.NullInt64
	var modNT sql.NullTime
	err = db.QueryRowContext(ctx, `SELECT size, modification FROM pg_stat_file($1, true)`, filePath).Scan(&sizeNS, &modNT)
	if err != nil {
		// Older signatures without missing_ok.
		err = db.QueryRowContext(ctx, `SELECT size, modification FROM pg_stat_file($1)`, filePath).Scan(&sizeNS, &modNT)
		if err != nil {
			return 0, time.Time{}, err
		}
	}
	if !sizeNS.Valid || sizeNS.Int64 < 0 {
		return 0, time.Time{}, fmt.Errorf("file missing: %s", filePath)
	}
	if modNT.Valid {
		mod = modNT.Time.UTC()
	}
	return sizeNS.Int64, mod, nil
}

func readCSVFileTail(ctx context.Context, db *sql.DB, filePath string, size int64) ([]byte, error) {
	if size <= 0 {
		return nil, nil
	}
	offset := int64(0)
	length := size
	if size > csvTailReadBytes {
		offset = size - csvTailReadBytes
		length = csvTailReadBytes
	}
	var content sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT pg_read_file($1, $2, $3)`, filePath, offset, length).Scan(&content); err != nil {
		return nil, fmt.Errorf("pg_read_file %s: %w", filePath, err)
	}
	if !content.Valid {
		return nil, nil
	}
	return []byte(content.String), nil
}
