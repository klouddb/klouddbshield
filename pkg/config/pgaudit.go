package config

import (
	"strings"
	"time"

	cons "github.com/klouddb/klouddbshield/pkg/const"
	"github.com/klouddb/klouddbshield/pkg/postgresdb"
)

// PgauditInput holds [pgaudit] settings from kshieldconfig.toml.
type PgauditInput struct {
	Enabled            bool     `toml:"enabled"`
	AnalyzeDBName      string   `toml:"analyze_dbname"`
	AllowPG19          bool     `toml:"allow_pg19"`
	PrivilegedUsers    []string `toml:"privileged_users"`
	PrivilegedRoles    []string `toml:"privileged_roles"`
	PgauditAnalyzePath string   `toml:"pgaudit_analyze_path"`
	SyncBatchSize      int      `toml:"sync_batch_size"`
	SyncInterval       string   `toml:"sync_interval"`
	MaxBatchesPerRun   int      `toml:"max_batches_per_run"`
	MaxDrainDuration   string   `toml:"max_drain_duration"`
}

// SyncBatchSizeOrDefault returns configured batch size or 500.
func (in PgauditInput) SyncBatchSizeOrDefault() int {
	if in.SyncBatchSize > 0 {
		return in.SyncBatchSize
	}
	return 500
}

// MaxBatchesPerRunOrDefault caps how many batches one cron invocation drains.
// The default keeps a 500-row batch size under 10k events per invocation.
func (in PgauditInput) MaxBatchesPerRunOrDefault() int {
	if in.MaxBatchesPerRun > 0 {
		return in.MaxBatchesPerRun
	}
	return 20
}

// MaxDrainDurationOrDefault bounds one invocation in wall-clock time so a
// backlog drain cannot overrun the next scheduled run.
func (in PgauditInput) MaxDrainDurationOrDefault() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(in.MaxDrainDuration)); err == nil && d > 0 {
		return d
	}
	return 90 * time.Second
}

// PgauditTargets returns postgres targets for PgAudit collection.
// Prefers [[crons]] entries named pgaudit (or all when enabled);
// falls back to top-level [postgres].
func (c *Config) PgauditTargets() []*postgresdb.Postgres {
	if c == nil {
		return nil
	}
	var out []*postgresdb.Postgres
	seen := map[string]bool{}
	add := func(p *postgresdb.Postgres) {
		if p == nil {
			return
		}
		for _, t := range p.ExpandTargets() {
			if t == nil {
				continue
			}
			key := t.Host + ":" + t.Port + "/" + t.DBName
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, t)
		}
	}

	for _, cron := range c.Crons {
		for _, cmd := range cron.Commands {
			name := strings.TrimSpace(cmd.Name)
			include := name == cons.RootCMD_PgAudit ||
				(name == cons.RootCMD_All && c.Pgaudit.Enabled)
			if !include {
				continue
			}
			for _, p := range cmd.Postgres {
				add(p)
			}
		}
	}
	if len(out) > 0 {
		return out
	}
	return c.PostgresTargets()
}

// AnalyzePostgres returns the postgres connection for pgaudit_analyze queries.
func (c *Config) AnalyzePostgres(pg *postgresdb.Postgres) *postgresdb.Postgres {
	if pg == nil {
		return nil
	}
	clone := *pg
	if c != nil {
		if db := strings.TrimSpace(c.Pgaudit.AnalyzeDBName); db != "" {
			clone.DBName = db
		}
	}
	return &clone
}

// ConfiguredAnalyzeDatabase returns the configured analyzer database name for resolver fallback.
func (c *Config) ConfiguredAnalyzeDatabase(pg *postgresdb.Postgres) string {
	if c != nil {
		if db := strings.TrimSpace(c.Pgaudit.AnalyzeDBName); db != "" {
			return db
		}
	}
	if pg != nil {
		return strings.TrimSpace(pg.DBName)
	}
	return ""
}
