package postgres

func schemaStatements() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS scan_results (
			id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL,
			hostname TEXT NOT NULL,
			started_at TEXT NOT NULL,
			finished_at TEXT NOT NULL,
			trigger TEXT NOT NULL DEFAULT 'cron',
			runner_name TEXT NOT NULL DEFAULT '',
			target_type TEXT NOT NULL DEFAULT 'postgres',
			target_id TEXT NOT NULL,
			target_host TEXT NOT NULL,
			target_port TEXT NOT NULL DEFAULT '',
			target_db TEXT NOT NULL DEFAULT '',
			run_status TEXT NOT NULL,
			features_run TEXT,
			overall_score DOUBLE PRECISION,
			total_pass INTEGER DEFAULT 0,
			total_fail INTEGER DEFAULT 0,
			report_json JSONB NOT NULL,
			pii_report_json JSONB,
			pii_scanned_at TEXT,
			backup_compliance_json JSONB,
			backup_compliance_scanned_at TEXT,
			error_message TEXT
		)`,
		`ALTER TABLE scan_results ADD COLUMN IF NOT EXISTS pii_report_json JSONB`,
		`ALTER TABLE scan_results ADD COLUMN IF NOT EXISTS pii_scanned_at TEXT`,
		`ALTER TABLE scan_results ADD COLUMN IF NOT EXISTS backup_compliance_json JSONB`,
		`ALTER TABLE scan_results ADD COLUMN IF NOT EXISTS backup_compliance_scanned_at TEXT`,
		`ALTER TABLE scan_results ADD COLUMN IF NOT EXISTS error_message TEXT`,
		`CREATE INDEX IF NOT EXISTS idx_scan_results_target ON scan_results(target_id, started_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_scan_results_node ON scan_results(node_id, started_at DESC)`,
		`CREATE TABLE IF NOT EXISTS guc_baseline (
			id TEXT PRIMARY KEY,
			label TEXT NOT NULL DEFAULT 'global',
			settings_json JSONB NOT NULL,
			updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS server_guc_snapshots (
			target_id TEXT PRIMARY KEY,
			target_host TEXT NOT NULL,
			node_id TEXT NOT NULL,
			settings_json JSONB NOT NULL,
			collected_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS guc_drift_ignores (
			id TEXT PRIMARY KEY,
			scope TEXT NOT NULL,
			target_id TEXT NOT NULL,
			instance_key TEXT NOT NULL,
			guc_name TEXT NOT NULL DEFAULT '',
			ignored_at TEXT NOT NULL
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_guc_drift_ignores_unique
			ON guc_drift_ignores(scope, instance_key, guc_name)`,
		`CREATE TABLE IF NOT EXISTS guc_server_groups (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL UNIQUE,
			description TEXT NOT NULL DEFAULT '',
			baseline_json JSONB NOT NULL,
			updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS guc_server_group_members (
			group_id TEXT NOT NULL,
			target_id TEXT NOT NULL,
			PRIMARY KEY (group_id, target_id)
		)`,
		`CREATE TABLE IF NOT EXISTS backup_compliance_policy (
			id TEXT PRIMARY KEY,
			policy_json JSONB NOT NULL,
			updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS collector_status (
			node_id TEXT PRIMARY KEY,
			hostname TEXT NOT NULL,
			ip TEXT,
			last_seen_at TIMESTAMPTZ NOT NULL,
			cron_running INTEGER NOT NULL DEFAULT 0,
			scheduled_jobs INTEGER NOT NULL DEFAULT 0,
			last_run_at TIMESTAMPTZ,
			last_error TEXT,
			updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS collector_runs (
			id BIGSERIAL PRIMARY KEY,
			node_id TEXT NOT NULL,
			trigger TEXT NOT NULL,
			started_at TIMESTAMPTZ NOT NULL,
			finished_at TIMESTAMPTZ,
			features TEXT,
			success INTEGER NOT NULL DEFAULT 0,
			error TEXT,
			FOREIGN KEY(node_id) REFERENCES collector_status(node_id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_collector_runs_node_started ON collector_runs(node_id, started_at DESC)`,
		`CREATE TABLE IF NOT EXISTS collector_activity (
			id BIGSERIAL PRIMARY KEY,
			node_id TEXT NOT NULL,
			kind TEXT NOT NULL,
			message TEXT NOT NULL,
			level TEXT,
			created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY(node_id) REFERENCES collector_status(node_id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_collector_activity_node_created ON collector_activity(node_id, created_at DESC)`,
		`CREATE TABLE IF NOT EXISTS collector_logs (
			id BIGSERIAL PRIMARY KEY,
			node_id TEXT NOT NULL,
			level TEXT,
			message TEXT NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY(node_id) REFERENCES collector_status(node_id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_collector_logs_node_created ON collector_logs(node_id, created_at DESC)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_events (
			id TEXT PRIMARY KEY,
			event_id TEXT NOT NULL UNIQUE,
			target_id TEXT NOT NULL,
			host TEXT NOT NULL DEFAULT '',
			timestamp TEXT NOT NULL DEFAULT '',
			user_name TEXT NOT NULL DEFAULT '',
			application_name TEXT NOT NULL DEFAULT '',
			database_name TEXT NOT NULL DEFAULT '',
			database_unavailable INTEGER NOT NULL DEFAULT 0,
			session_id TEXT NOT NULL DEFAULT '',
			statement_id BIGINT NOT NULL DEFAULT 0,
			substatement_id BIGINT NOT NULL DEFAULT 0,
			log_time TEXT NOT NULL DEFAULT '',
			session_line_num BIGINT NOT NULL DEFAULT 0,
			action TEXT NOT NULL DEFAULT '',
			object_type TEXT NOT NULL DEFAULT '',
			object_name TEXT NOT NULL DEFAULT '',
			statement TEXT NOT NULL DEFAULT '',
			report_class TEXT NOT NULL DEFAULT '',
			postgres_major INTEGER NOT NULL DEFAULT 0,
			pgaudit_version TEXT NOT NULL DEFAULT '',
			synced_at TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_sync_state (
			target_id TEXT PRIMARY KEY,
			last_log_time TEXT NOT NULL DEFAULT '',
			last_session_id TEXT NOT NULL DEFAULT '',
			last_session_line_num BIGINT NOT NULL DEFAULT 0,
			last_successful_collector_sync TEXT NOT NULL DEFAULT '',
			last_collected_event_timestamp TEXT NOT NULL DEFAULT '',
			collector_error_state TEXT NOT NULL DEFAULT '',
			postgres_major INTEGER NOT NULL DEFAULT 0,
			pgaudit_version TEXT NOT NULL DEFAULT '',
			readiness_status TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_approvals (
			event_id TEXT PRIMARY KEY REFERENCES pgaudit_events(event_id),
			status TEXT NOT NULL DEFAULT '',
			ticket_id TEXT NOT NULL DEFAULT '',
			notes TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL DEFAULT '',
			updated_by TEXT NOT NULL DEFAULT ''
		)`,
		// Independent classification columns; report_class is retained for
		// backward compatibility.
		`ALTER TABLE pgaudit_events ADD COLUMN IF NOT EXISTS activity_class TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE pgaudit_events ADD COLUMN IF NOT EXISTS is_privileged INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE pgaudit_events ADD COLUMN IF NOT EXISTS classifier_version INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE pgaudit_events ADD COLUMN IF NOT EXISTS is_pii_access INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE pgaudit_events ADD COLUMN IF NOT EXISTS pii_columns TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX IF NOT EXISTS idx_pgaudit_events_activity ON pgaudit_events(activity_class)`,
		`CREATE INDEX IF NOT EXISTS idx_pgaudit_events_privileged ON pgaudit_events(is_privileged)`,
		`CREATE INDEX IF NOT EXISTS idx_pgaudit_events_classifier ON pgaudit_events(classifier_version)`,
		`CREATE INDEX IF NOT EXISTS idx_pgaudit_events_timestamp ON pgaudit_events(timestamp)`,
		`ALTER TABLE pgaudit_sync_state ADD COLUMN IF NOT EXISTS last_analyzed_log_time TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE pgaudit_sync_state ADD COLUMN IF NOT EXISTS last_source_audit_timestamp TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE IF NOT EXISTS pgaudit_daily_summaries (
			target_id TEXT NOT NULL,
			summary_date TEXT NOT NULL,
			host TEXT NOT NULL DEFAULT '',
			event_count INTEGER NOT NULL DEFAULT 0,
			privileged_count INTEGER NOT NULL DEFAULT 0,
			role_change_count INTEGER NOT NULL DEFAULT 0,
			schema_change_count INTEGER NOT NULL DEFAULT 0,
			pii_access_count INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (target_id, summary_date)
		)`,
		`ALTER TABLE pgaudit_daily_summaries ADD COLUMN IF NOT EXISTS pii_access_count INTEGER NOT NULL DEFAULT 0`,
		`CREATE INDEX IF NOT EXISTS idx_pgaudit_daily_summaries_host ON pgaudit_daily_summaries(host)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_daily_action_counts (
			target_id TEXT NOT NULL,
			summary_date TEXT NOT NULL,
			report_class TEXT NOT NULL,
			action TEXT NOT NULL,
			count INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (target_id, summary_date, report_class, action)
		)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_daily_user_counts (
			target_id TEXT NOT NULL,
			summary_date TEXT NOT NULL,
			report_class TEXT NOT NULL,
			user_name TEXT NOT NULL,
			action TEXT NOT NULL DEFAULT '',
			count INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (target_id, summary_date, report_class, user_name, action)
		)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_summary_batches (
			target_id TEXT NOT NULL,
			batch_end_log_time TEXT NOT NULL,
			batch_end_session_id TEXT NOT NULL,
			batch_end_session_line_num BIGINT NOT NULL,
			applied_at TEXT NOT NULL,
			PRIMARY KEY (target_id, batch_end_log_time, batch_end_session_id, batch_end_session_line_num)
		)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_daily_approvals (
			target_id TEXT NOT NULL,
			summary_date TEXT NOT NULL,
			report_class TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT '',
			ticket_id TEXT NOT NULL DEFAULT '',
			notes TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL DEFAULT '',
			updated_by TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (target_id, summary_date, report_class)
		)`,
		`CREATE TABLE IF NOT EXISTS pgaudit_settings (
			id TEXT PRIMARY KEY,
			timezone TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS logparser_inactive_users (
			target_id TEXT NOT NULL,
			target_host TEXT NOT NULL DEFAULT '',
			entity_key TEXT NOT NULL,
			inactive_since TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY (target_id, entity_key)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_logparser_inactive_users_target ON logparser_inactive_users(target_id)`,
		`CREATE TABLE IF NOT EXISTS logparser_unused_hba (
			target_id TEXT NOT NULL,
			target_host TEXT NOT NULL DEFAULT '',
			entity_key TEXT NOT NULL,
			line_no TEXT NOT NULL DEFAULT '',
			line_text TEXT NOT NULL DEFAULT '',
			unused_since TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY (target_id, entity_key)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_logparser_unused_hba_target ON logparser_unused_hba(target_id)`,
		`CREATE TABLE IF NOT EXISTS logparser_client_ips (
			target_id TEXT NOT NULL,
			target_host TEXT NOT NULL DEFAULT '',
			entity_key TEXT NOT NULL,
			first_seen TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY (target_id, entity_key)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_logparser_client_ips_target ON logparser_client_ips(target_id)`,
	}
}
