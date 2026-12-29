package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestWorkerDurableJobExecutionIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run durable worker integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create integration database pool: %v", err)
	}
	if err := db.Ping(ctx); err != nil {
		db.Close()
		t.Fatalf("connect to integration database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	orgID := uuid.New()
	slug := "worker-test-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,$2,$3)`,
		orgID, "Durable Worker Integration Test", slug); err != nil {
		t.Fatalf("create test organization: %v", err)
	}
	t.Cleanup(func() {
		_, err := db.Exec(context.Background(), `DELETE FROM outbox WHERE aggregate_id IN
			(SELECT id FROM jobs WHERE organization_id=$1)`, orgID)
		if err != nil {
			t.Errorf("delete worker integration outbox records: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, orgID); err != nil {
			t.Errorf("delete worker integration organization: %v", err)
		}
	})

	agentJobID, workerJobID := uuid.New(), uuid.New()
	if _, err := db.Exec(ctx, `INSERT INTO jobs
		(id,organization_id,type,payload,status,retry_safe,execution_target)
		VALUES($1,$2,'test.agent','{}'::jsonb,'pending',TRUE,'agent'),
		      ($3,$2,'test.worker','{}'::jsonb,'pending',TRUE,'worker')`,
		agentJobID, orgID, workerJobID); err != nil {
		t.Fatalf("insert target-specific jobs: %v", err)
	}
	claimed, err := claimNextJob(ctx, db, orgID)
	if err != nil {
		t.Fatalf("claim worker-targeted job: %v", err)
	}
	if claimed.ID != workerJobID || claimed.Attempts != 1 || claimed.LeaseToken == uuid.Nil {
		t.Fatalf("claimed worker job = %#v", claimed)
	}
	if err := executeClaimedJob(ctx, db, claimed, map[string]workerJobHandler{
		"test.worker": func(context.Context, json.RawMessage) (any, error) {
			return map[string]string{"result": "ok"}, nil
		},
	}); err != nil {
		t.Fatalf("execute worker job: %v", err)
	}
	var agentStatus, workerStatus string
	if err := db.QueryRow(ctx, `SELECT status FROM jobs WHERE id=$1`, agentJobID).Scan(&agentStatus); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT status FROM jobs WHERE id=$1`, workerJobID).Scan(&workerStatus); err != nil {
		t.Fatal(err)
	}
	if agentStatus != "pending" || workerStatus != "succeeded" {
		t.Fatalf("Agent job status=%q worker job status=%q", agentStatus, workerStatus)
	}

	retryJobID, retryLease := uuid.New(), uuid.New()
	if _, err := db.Exec(ctx, `INSERT INTO jobs
		(id,organization_id,type,payload,status,retry_safe,execution_target,attempts,max_attempts,lease_token,lease_until)
		VALUES($1,$2,'test.retry','{}'::jsonb,'running',TRUE,'worker',1,3,$3,NOW()+INTERVAL '1 minute')`,
		retryJobID, orgID, retryLease); err != nil {
		t.Fatalf("insert retry test job: %v", err)
	}
	retryJob := workerJob{
		ID: retryJobID, Type: "test.retry", RetrySafe: true, Attempts: 1,
		MaxAttempts: 3, LeaseToken: retryLease,
	}
	if err := finishJobFailure(ctx, db, retryJob, errors.New("temporary outage")); err != nil {
		t.Fatalf("record retryable job failure: %v", err)
	}
	var retryStatus string
	var availableAt time.Time
	var clearedLease pgtype.UUID
	if err := db.QueryRow(ctx, `SELECT status,available_at,lease_token FROM jobs WHERE id=$1`, retryJobID).
		Scan(&retryStatus, &availableAt, &clearedLease); err != nil {
		t.Fatal(err)
	}
	if retryStatus != "pending" || !availableAt.After(time.Now()) || clearedLease.Valid {
		t.Fatalf("retry job status=%q available_at=%s lease_token=%v", retryStatus, availableAt, clearedLease)
	}

	permanentID, permanentLease := uuid.New(), uuid.New()
	if _, err := db.Exec(ctx, `INSERT INTO jobs
		(id,organization_id,type,payload,status,retry_safe,execution_target,attempts,max_attempts,lease_token,lease_until)
		VALUES($1,$2,'test.permanent','{}'::jsonb,'running',TRUE,'worker',1,3,$3,NOW()+INTERVAL '1 minute')`,
		permanentID, orgID, permanentLease); err != nil {
		t.Fatalf("insert permanent test job: %v", err)
	}
	permanentJob := workerJob{
		ID: permanentID, Type: "test.permanent", RetrySafe: true, Attempts: 1,
		MaxAttempts: 3, LeaseToken: permanentLease,
	}
	if err := finishJobFailure(ctx, db, permanentJob, permanent(errors.New("invalid request"))); err != nil {
		t.Fatalf("record permanent job failure: %v", err)
	}
	var permanentStatus string
	if err := db.QueryRow(ctx, `SELECT status FROM jobs WHERE id=$1`, permanentID).Scan(&permanentStatus); err != nil {
		t.Fatal(err)
	}
	if permanentStatus != "failed" {
		t.Fatalf("permanent job status=%q, want failed", permanentStatus)
	}
}
