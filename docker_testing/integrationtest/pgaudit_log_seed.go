package main

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
)

type seedAuditEvent struct {
	auditClass string
	command    string
	objType    string
	objName    string
	sql        string
}

var seedEvents = []seedAuditEvent{
	{"READ", "SELECT", "TABLE", "public.customers", "SELECT id, email FROM public.customers;"},
	{"READ", "SELECT", "TABLE", "public.orders", "SELECT id, total FROM public.orders;"},
	{"WRITE", "INSERT", "TABLE", "public.orders", "INSERT INTO public.orders (customer_id, total) VALUES (101, 2500);"},
	{"WRITE", "UPDATE", "TABLE", "public.customers", "UPDATE public.customers SET email='test@example.com' WHERE id=101;"},
	{"WRITE", "DELETE", "TABLE", "public.sessions", "DELETE FROM public.sessions WHERE id=101;"},
	{"DDL", "CREATE TABLE", "TABLE", "public.test_audit", "CREATE TABLE public.test_audit (id INT, name TEXT);"},
	{"DDL", "ALTER TABLE", "TABLE", "public.customers", "ALTER TABLE public.customers ADD COLUMN test_flag BOOLEAN;"},
	{"ROLE", "GRANT", "ROLE", "test_analyst", "GRANT SELECT ON public.orders TO test_analyst;"},
	{"ROLE", "REVOKE", "ROLE", "test_analyst", "REVOKE SELECT ON public.orders FROM test_analyst;"},
}

func init() {
	var (
		logDir string
		days   int
		perDay int
	)
	cmd := cobra.Command{
		Use:   "seed-pgaudit-90d-logs",
		Short: "Write 90-day PostgreSQL-style AUDIT text logs for pgaudit_analyze ingestion tests",
		Long: `Creates one log file per IST calendar day with synthetic AUDIT lines (READ/WRITE/DDL/ROLE).
Run pgaudit_analyze on the directory, then ciscollector with [pgaudit] enabled.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runPgauditLogSeed(logDir, days, perDay)
		},
	}
	cmd.Flags().StringVar(&logDir, "log-dir", "/var/lib/postgresql/18/main/log", "Output directory for postgresql-seed90d-*.log files")
	cmd.Flags().IntVar(&days, "days", 90, "Number of IST calendar days to generate (inclusive ending today)")
	cmd.Flags().IntVar(&perDay, "per-day", 100, "AUDIT lines per day file")
	rootCmd.AddCommand(&cmd)
}

func runPgauditLogSeed(logDir string, days, perDay int) error {
	if days < 1 {
		return fmt.Errorf("days must be >= 1")
	}
	if perDay < 1 {
		return fmt.Errorf("per-day must be >= 1")
	}
	loc, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		return fmt.Errorf("load Asia/Kolkata: %w", err)
	}
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return fmt.Errorf("mkdir log dir: %w", err)
	}

	today := time.Now().In(loc).Truncate(24 * time.Hour)
	start := today.AddDate(0, 0, -(days - 1))
	rng := rand.New(rand.NewSource(90))
	total := 0

	for offset := 0; offset < days; offset++ {
		day := start.AddDate(0, 0, offset)
		path := filepath.Join(logDir, fmt.Sprintf("postgresql-seed90d-%s.log", day.Format("2006-01-02")))
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return fmt.Errorf("open %s: %w", path, err)
		}
		for i := 0; i < perDay; i++ {
			hour := (i * 13) % 24
			minute := (i * 17) % 60
			second := (i * 23) % 60
			ts := time.Date(day.Year(), day.Month(), day.Day(), hour, minute, second, 0, loc)
			ev := seedEvents[rng.Intn(len(seedEvents))]
			pid := 20000 + i
			sessionLine := i + 1
			line := fmt.Sprintf(
				"%s postgres postgres [%d]: AUDIT: SESSION,1,%d,%s,%s,%s,%s,%s\n",
				ts.Format("2006-01-02 15:04:05.000000 MST"),
				pid,
				sessionLine,
				ev.auditClass,
				ev.command,
				ev.objType,
				ev.objName,
				ev.sql,
			)
			if _, err := f.WriteString(line); err != nil {
				_ = f.Close()
				return fmt.Errorf("write %s: %w", path, err)
			}
			total++
		}
		if err := f.Close(); err != nil {
			return err
		}
	}

	fmt.Println("90-DAY SEED GENERATION COMPLETED")
	fmt.Printf("Date range : %s to %s\n", start.Format("2006-01-02"), today.Format("2006-01-02"))
	fmt.Printf("Files      : %d\n", days)
	fmt.Printf("Records    : %d\n", total)
	fmt.Printf("Directory  : %s\n", logDir)
	return nil
}
