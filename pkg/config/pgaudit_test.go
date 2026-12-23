package config

import (
	"testing"

	cons "github.com/klouddb/klouddbshield/pkg/const"
	"github.com/klouddb/klouddbshield/pkg/postgresdb"
)

func TestPgauditTargetsFromCrons(t *testing.T) {
	cfg := &Config{
		Pgaudit: PgauditInput{Enabled: true},
		Crons: []Cron{{
			Schedule: "0 * * * *",
			Commands: []Command{{
				Name: cons.RootCMD_PgAudit,
				Postgres: []*postgresdb.Postgres{
					{Host: "db1", Port: "5432", DBName: "app"},
				},
			}},
		}},
	}
	targets := cfg.PgauditTargets()
	if len(targets) != 1 || targets[0].Host != "db1" {
		t.Fatalf("targets=%+v", targets)
	}
}

func TestPgauditSyncBatchSizeDefault(t *testing.T) {
	if (PgauditInput{}).SyncBatchSizeOrDefault() != 500 {
		t.Fatal("expected default batch size 500")
	}
}

func TestAnalyzePostgresUsesAnalyzeDBName(t *testing.T) {
	cfg := &Config{
		Pgaudit: PgauditInput{AnalyzeDBName: "pgaudit_test"},
	}
	pg := &postgresdb.Postgres{Host: "localhost", Port: "5432", DBName: "app"}
	got := cfg.AnalyzePostgres(pg)
	if got.DBName != "pgaudit_test" {
		t.Fatalf("dbname=%q", got.DBName)
	}
}
