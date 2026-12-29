package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type integrationBackupStore struct {
	removed  []string
	verified int
}

func (s *integrationBackupStore) bucketName() string                 { return "integration-backups" }
func (s *integrationBackupStore) ensureBucket(context.Context) error { return nil }
func (s *integrationBackupStore) uploadPostgresDump(context.Context, string, string) (int64, string, error) {
	return 128, strings.Repeat("a", 64), nil
}
func (s *integrationBackupStore) verify(context.Context, string, int64, string) error {
	s.verified++
	return nil
}
func (s *integrationBackupStore) remove(_ context.Context, objectKey string) error {
	s.removed = append(s.removed, objectKey)
	return nil
}

func TestBackupAndWorkflowHandlersIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run backup/workflow integration tests")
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
	slug := "backup-workflow-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,'Backup Workflow Integration',$2)`, orgID, slug); err != nil {
		t.Fatalf("create organization fixture: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(context.Background(), `DELETE FROM outbox WHERE aggregate_id IN
			(SELECT id FROM jobs WHERE organization_id=$1)`, orgID); err != nil {
			t.Errorf("delete backup/workflow integration outbox records: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, orgID); err != nil {
			t.Errorf("delete backup/workflow integration organization: %v", err)
		}
	})

	store := &integrationBackupStore{}
	backupID := uuid.New()
	objectKey := "integration/" + backupID.String() + ".dump"
	if _, err := db.Exec(ctx, `INSERT INTO backup_runs
		(id,organization_id,status,bucket,object_key,expires_at)
		VALUES($1,$2,'queued',$3,$4,NOW()+INTERVAL '1 day')`,
		backupID, orgID, store.bucketName(), objectKey); err != nil {
		t.Fatalf("create backup fixture: %v", err)
	}
	backupHandlers := newBackupJobHandlers(db, store, databaseURL)
	backupPayload, _ := json.Marshal(map[string]string{"backup_id": backupID.String()})
	if _, err := backupHandlers["backup.create"](ctx, backupPayload); err != nil {
		t.Fatalf("create backup: %v", err)
	}
	var backupStatus, checksum string
	var size int64
	if err := db.QueryRow(ctx, `SELECT status,size_bytes,trim(checksum_sha256) FROM backup_runs WHERE id=$1`, backupID).
		Scan(&backupStatus, &size, &checksum); err != nil {
		t.Fatalf("read completed backup metadata: %v", err)
	}
	if backupStatus != "succeeded" || size != 128 || checksum != strings.Repeat("a", 64) {
		t.Fatalf("backup status=%q size=%d checksum=%q", backupStatus, size, checksum)
	}
	if _, err := backupHandlers["backup.verify"](ctx, backupPayload); err != nil {
		t.Fatalf("verify backup: %v", err)
	}
	if store.verified != 1 {
		t.Fatalf("backup verify calls = %d, want 1", store.verified)
	}
	if _, err := db.Exec(ctx, `UPDATE backup_runs SET expires_at=NOW()-INTERVAL '1 minute' WHERE id=$1`, backupID); err != nil {
		t.Fatalf("expire backup fixture: %v", err)
	}
	if _, err := backupHandlers["backup.retention"](ctx, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("run backup retention: %v", err)
	}
	if len(store.removed) != 1 || store.removed[0] != objectKey {
		t.Fatalf("removed backup objects = %#v", store.removed)
	}
	if err := db.QueryRow(ctx, `SELECT status FROM backup_runs WHERE id=$1`, backupID).Scan(&backupStatus); err != nil {
		t.Fatalf("read expired backup state: %v", err)
	}
	if backupStatus != "expired" {
		t.Fatalf("expired backup status = %q", backupStatus)
	}

	workflowID, runID := uuid.New(), uuid.New()
	definition := json.RawMessage(`{"steps":[{"key":"check","type":"workflow.condition","config":{"left":{"ready":true},"operator":"equals","right":{"ready":true}}}]}`)
	if _, err := db.Exec(ctx, `INSERT INTO workflows(id,organization_id,name,definition) VALUES($1,$2,'Integration workflow',$3)`,
		workflowID, orgID, definition); err != nil {
		t.Fatalf("create workflow fixture: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO workflow_runs(id,workflow_id,organization_id,status)
		VALUES($1,$2,$3,'queued')`, runID, workflowID, orgID); err != nil {
		t.Fatalf("create workflow run fixture: %v", err)
	}
	workflowPayload, _ := json.Marshal(map[string]string{"workflow_run_id": runID.String()})
	if _, err := newWorkflowJobHandlers(db, store)["workflow.run"](ctx, workflowPayload); err != nil {
		t.Fatalf("execute workflow: %v", err)
	}
	var runStatus, stepStatus string
	var stepCount int
	if err := db.QueryRow(ctx, `SELECT wr.status,ws.status,COUNT(*) OVER()
		FROM workflow_runs wr JOIN workflow_step_runs ws ON ws.workflow_run_id=wr.id WHERE wr.id=$1`,
		runID).Scan(&runStatus, &stepStatus, &stepCount); err != nil {
		t.Fatalf("read workflow execution result: %v", err)
	}
	if runStatus != "succeeded" || stepStatus != "succeeded" || stepCount != 1 {
		t.Fatalf("workflow status=%q step status=%q count=%d", runStatus, stepStatus, stepCount)
	}
}
