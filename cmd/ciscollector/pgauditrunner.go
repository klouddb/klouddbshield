package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/klouddb/klouddbshield/pkg/config"
	"github.com/klouddb/klouddbshield/pkg/mainserverclient"
	"github.com/klouddb/klouddbshield/pkg/pgaudit"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/analyze"
	pgauditdaily "github.com/klouddb/klouddbshield/pkg/pgaudit/daily"
	"github.com/klouddb/klouddbshield/pkg/pgaudit/sync"
	"github.com/klouddb/klouddbshield/pkg/postgresdb"
	"github.com/klouddb/klouddbshield/pkg/reportstore"
)

type pgauditRunner struct {
	postgresConfig *postgresdb.Postgres
	shieldConfig   *config.Config
}

func newPgauditRunner(postgresConfig *postgresdb.Postgres, shieldConfig *config.Config) *pgauditRunner {
	return &pgauditRunner{
		postgresConfig: postgresConfig,
		shieldConfig:   shieldConfig,
	}
}

func (p *pgauditRunner) cronProcess(ctx context.Context) error {
	return p.run(ctx, "cron")
}

func (p *pgauditRunner) run(ctx context.Context, trigger string) error {
	if p.postgresConfig == nil {
		return fmt.Errorf("postgres config is required for pgaudit sync")
	}
	if p.shieldConfig == nil || !p.shieldConfig.Pgaudit.Enabled {
		return nil
	}
	if !p.shieldConfig.MainServer.Enabled {
		fmt.Println("> PgAudit sync skipped: mainserver is not enabled")
		return nil
	}

	client, err := mainserverclient.New(p.shieldConfig)
	if err != nil {
		return err
	}

	analyzePG := p.shieldConfig.AnalyzePostgres(p.postgresConfig)
	store, _, err := postgresdb.Open(*analyzePG)
	if err != nil {
		return fmt.Errorf("error opening postgres connection: %v", err)
	}
	defer func() { _ = store.Close() }()

	host := reportstore.ResolveTargetHost(p.postgresConfig.Host, client.Hostname())
	targetPG := *p.postgresConfig
	targetPG.Host = host
	targetID := reportstore.TargetID(&targetPG)

	var pgVersion string
	if err := store.QueryRowContext(ctx, "SELECT version()").Scan(&pgVersion); err != nil {
		return fmt.Errorf("query postgres version: %w", err)
	}
	postgresMajor := pgaudit.ParsePostgresMajor(pgVersion)
	pgauditVersion, _, err := pgaudit.QueryPgAuditExtVersion(ctx, store)
	if err != nil {
		return fmt.Errorf("query pgaudit version: %w", err)
	}

	probeInput := sync.ReadinessProbeInput{
		PostgresMajor:  postgresMajor,
		AllowPG19:      p.shieldConfig.Pgaudit.AllowPG19,
		PgAuditVersion: pgauditVersion,
	}
	signals := sync.ProbeReadiness(ctx, store, probeInput)
	activityOK := signals.LastAnalyzedLogTime != nil

	privileged, err := sync.LoadPrivilegedContext(ctx, store,
		p.shieldConfig.Pgaudit.PrivilegedUsers,
		p.shieldConfig.Pgaudit.PrivilegedRoles,
	)
	if err != nil {
		return err
	}

	remoteState, err := client.GetPgauditSyncState(ctx, targetID)
	if err != nil {
		return fmt.Errorf("fetch sync state: %w", err)
	}
	cursor := sync.ZeroCursor()
	var lastSuccessfulSync *time.Time
	if remoteState != nil {
		cursor = sync.CursorFromSyncState(
			remoteState.LastLogTime,
			remoteState.LastSessionID,
			remoteState.LastSessionLineNum,
		)
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(remoteState.LastSuccessfulCollectorSync)); err == nil {
			lastSuccessfulSync = &t
		}
	}

	readiness := sync.EvaluateFromProbe(probeInput, signals, activityOK, lastSuccessfulSync != nil, lastSuccessfulSync)

	analyzedLogTime := ""
	if signals.LastAnalyzedLogTime != nil {
		analyzedLogTime = signals.LastAnalyzedLogTime.UTC().Format(time.RFC3339)
	}
	sourceAuditTS := ""
	if signals.LastSourceAuditTime != nil {
		sourceAuditTS = signals.LastSourceAuditTime.UTC().Format(time.RFC3339)
	} else if remoteState != nil {
		// Carry forward last good T_source on temporary probe failure; never invent lag.
		sourceAuditTS = strings.TrimSpace(remoteState.LastSourceAuditTimestamp)
	}

	fetchIn := sync.FetchInput{
		Cursor:             cursor,
		Limit:              p.shieldConfig.Pgaudit.SyncBatchSizeOrDefault(),
		ConfiguredDatabase: p.shieldConfig.ConfiguredAnalyzeDatabase(p.postgresConfig),
		TargetID:           targetID,
		Host:               host,
		PostgresMajor:      postgresMajor,
		PgAuditVersion:     pgauditVersion,
		Privileged:         privileged,
	}
	// last_collected_event_timestamp is carried forward so an empty fetch never
	// blanks out or fabricates the dashboard's Last Event.
	lastCollected := ""
	if remoteState != nil {
		lastCollected = strings.TrimSpace(remoteState.LastCollectedEventTimestamp)
	}

	piiInv, piiErr := client.GetPiiInventoryForTarget(ctx, targetID)
	if piiErr != nil {
		fmt.Printf("> PgAudit PII inventory fetch for %s: %v (PII access matching skipped)\n", targetID, piiErr)
	} else if !piiInv.Available() {
		fmt.Printf("> PgAudit PII inventory for %s: none on main-server (PII tab will stay empty until PII scanner runs)\n", targetID)
	}

	baseState := mainserverclient.PgauditSyncStateResponse{
		TargetID:                 targetID,
		CollectorErrorState:      "",
		PostgresMajor:            postgresMajor,
		PgAuditVersion:           pgauditVersion,
		ReadinessStatus:          string(readiness.Status),
		LastAnalyzedLogTime:      analyzedLogTime,
		LastSourceAuditTimestamp: sourceAuditTS,
	}

	var reportablePushed int
	drainIn := sync.DrainInput{
		Cursor:     cursor,
		BatchSize:  fetchIn.Limit,
		MaxBatches: p.shieldConfig.Pgaudit.MaxBatchesPerRunOrDefault(),
		Deadline:   time.Now().Add(p.shieldConfig.Pgaudit.MaxDrainDurationOrDefault()),
		Fetch: func(ctx context.Context, cur sync.CompositeCursor, limit int) (sync.DrainBatch, error) {
			in := fetchIn
			in.Cursor = cur
			in.Limit = limit
			rows, err := sync.FetchAuditRows(ctx, store, in)
			if err != nil {
				return sync.DrainBatch{}, err
			}
			events := sync.DedupeEventsByEventID(sync.NormalizeRows(rows, in))
			if piiInv.Available() {
				for i := range events {
					analyze.ApplyPiiAccess(&events[i], piiInv)
				}
			}
			return sync.DrainBatch{Events: events, RowCount: len(rows)}, nil
		},
		Push: func(ctx context.Context, batch sync.DrainBatch, next sync.CompositeCursor) error {
			// Cursor next is derived from ALL source events in the batch
			// (Drain → CursorAfterEvents). Only reportable events are pushed.
			reportable := sync.FilterStoredCompacts(batch.Events)
			last := batch.Events[len(batch.Events)-1]
			state := baseState
			state.LastLogTime = next.LogTime.UTC().Format(time.RFC3339)
			state.LastSessionID = next.SessionID
			state.LastSessionLineNum = next.SessionLineNum
			state.LastCollectedEventTimestamp = last.Timestamp.UTC().Format(time.RFC3339)
			state.LastSuccessfulCollectorSync = time.Now().UTC().Format(time.RFC3339)
			rollups := pgauditdaily.IngestFromDeltas(pgauditdaily.AggregateReportable(reportable))
			if err := mainserverclient.PushPgauditDailyRollups(ctx, p.shieldConfig, client, &targetPG,
				rollups, reportable, state, trigger); err != nil {
				return fmt.Errorf("pgaudit ingest push failed: %w", err)
			}
			lastCollected = state.LastCollectedEventTimestamp
			reportablePushed += len(reportable)
			return nil
		},
	}

	result, drainErr := sync.Drain(ctx, drainIn)
	if drainErr != nil {
		return drainErr
	}

	if result.Batches == 0 {
		// Nothing fetched. Confirm the analyzer really has nothing past the
		// cursor before reporting a successful sync.
		more, err := sync.HasJoinedRowsAfterCursor(ctx, store, result.Cursor)
		if err != nil {
			return err
		}
		if !sync.EmptyFetchIsCaughtUp(0, more) {
			return fmt.Errorf("pgaudit fetch returned 0 rows but analyzer has events after cursor log_time=%s session=%s line=%d",
				sync.CursorBindLogTime(result.Cursor.LogTime), result.Cursor.SessionID, result.Cursor.SessionLineNum)
		}
		state := baseState
		state.LastLogTime = result.Cursor.LogTime.UTC().Format(time.RFC3339)
		state.LastSessionID = result.Cursor.SessionID
		state.LastSessionLineNum = result.Cursor.SessionLineNum
		state.LastCollectedEventTimestamp = lastCollected
		state.LastSuccessfulCollectorSync = time.Now().UTC().Format(time.RFC3339)
		if err := mainserverclient.PushPgauditDailyRollups(ctx, p.shieldConfig, client, &targetPG,
			pgauditdaily.DailyRollups{}, nil, state, trigger); err != nil {
			return fmt.Errorf("pgaudit ingest push failed: %w", err)
		}
	}
	_ = client.FlushRetries(ctx)

	fmt.Printf("> PgAudit sync for %s: %d source / %d reportable in %d batch(es) (caught_up=%t stop=%s readiness=%s)\n",
		targetID, result.Events, reportablePushed, result.Batches, result.CaughtUp, result.StopCode, readiness.Status)
	return nil
}
