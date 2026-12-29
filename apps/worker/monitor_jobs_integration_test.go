package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	infrapilot_monitor "github.com/infrapilot/infrapilot/internal/monitor"
)

func TestMonitorFailureMaintenanceAndRecoveryIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run monitoring integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create monitoring integration database pool: %v", err)
	}
	if err := db.Ping(ctx); err != nil {
		db.Close()
		t.Fatalf("connect to monitoring integration database: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	orgID := uuid.New()
	if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,$2,$3)`,
		orgID, "Monitor Integration Test", "monitor-test-"+strings.ReplaceAll(uuid.NewString(), "-", "")); err != nil {
		t.Fatalf("create monitoring test organization: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, orgID); err != nil {
			t.Errorf("delete monitoring test organization: %v", err)
		}
	})

	monitorID := uuid.New()
	if _, err := db.Exec(ctx, `INSERT INTO monitors
		(id,organization_id,name,type,target,failure_threshold)
		VALUES($1,$2,'test endpoint','http','https://example.com',2)`, monitorID, orgID); err != nil {
		t.Fatalf("create monitor: %v", err)
	}
	windowID := uuid.New()
	if _, err := db.Exec(ctx, `INSERT INTO maintenance_windows
		(id,organization_id,name,starts_at,ends_at)
		VALUES($1,$2,'test window',NOW()-INTERVAL '1 minute',NOW()+INTERVAL '1 minute')`, windowID, orgID); err != nil {
		t.Fatalf("create maintenance window: %v", err)
	}
	down := infrapilot_monitor.Result{Status: "down", LatencyMS: 37, Error: "connection failed"}
	if err := saveMonitorCheck(ctx, db, monitorID, orgID, 2, down); err != nil {
		t.Fatalf("save first failed check: %v", err)
	}
	var incidents int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM incidents WHERE monitor_id=$1`, monitorID).Scan(&incidents); err != nil {
		t.Fatal(err)
	}
	if incidents != 0 {
		t.Fatalf("maintenance window allowed %d incident(s)", incidents)
	}
	if _, err := db.Exec(ctx, `UPDATE maintenance_windows SET ends_at=NOW()-INTERVAL '1 second' WHERE id=$1`, windowID); err != nil {
		t.Fatal(err)
	}
	if err := saveMonitorCheck(ctx, db, monitorID, orgID, 2, down); err != nil {
		t.Fatalf("save threshold failure: %v", err)
	}
	var incidentID uuid.UUID
	var incidentStatus string
	if err := db.QueryRow(ctx, `SELECT id,status FROM incidents WHERE monitor_id=$1`, monitorID).
		Scan(&incidentID, &incidentStatus); err != nil {
		t.Fatalf("load opened monitor incident: %v", err)
	}
	if incidentStatus != "open" {
		t.Fatalf("incident status = %q, want open", incidentStatus)
	}
	if err := saveMonitorCheck(ctx, db, monitorID, orgID, 2,
		infrapilot_monitor.Result{Status: "up", LatencyMS: 15}); err != nil {
		t.Fatalf("save recovered check: %v", err)
	}
	if err := db.QueryRow(ctx, `SELECT status FROM incidents WHERE id=$1`, incidentID).Scan(&incidentStatus); err != nil {
		t.Fatal(err)
	}
	if incidentStatus != "resolved" {
		t.Fatalf("recovered incident status = %q, want resolved", incidentStatus)
	}
	var checks, events int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM monitor_checks WHERE monitor_id=$1`, monitorID).Scan(&checks); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM incident_events WHERE incident_id=$1`, incidentID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if checks != 3 || events != 2 {
		t.Fatalf("checks=%d events=%d, want 3 and 2", checks, events)
	}

	channelID, deliveryID := uuid.New(), uuid.New()
	if _, err := db.Exec(ctx, `INSERT INTO notification_channels
		(id,organization_id,name,type,encrypted_url) VALUES($1,$2,'test channel','webhook','not-a-valid-ciphertext')`,
		channelID, orgID); err != nil {
		t.Fatalf("create notification channel: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO notification_deliveries
		(id,organization_id,channel_id,incident_id,event_type,payload)
		VALUES($1,$2,$3,$4,'opened','{}'::jsonb)`, deliveryID, orgID, channelID, incidentID); err != nil {
		t.Fatalf("create notification delivery: %v", err)
	}
	if err := deliverNotification(ctx, db, nil, deliveryID); err != nil {
		t.Fatalf("record retryable notification failure: %v", err)
	}
	var deliveryStatus string
	var attempts int
	var nextAttempt time.Time
	if err := db.QueryRow(ctx, `SELECT status,attempts,next_attempt_at FROM notification_deliveries WHERE id=$1`,
		deliveryID).Scan(&deliveryStatus, &attempts, &nextAttempt); err != nil {
		t.Fatal(err)
	}
	if deliveryStatus != "pending" || attempts != 1 || !nextAttempt.After(time.Now()) {
		t.Fatalf("notification status=%q attempts=%d next_attempt=%s", deliveryStatus, attempts, nextAttempt)
	}
	if _, err := db.Exec(ctx, `UPDATE notification_deliveries SET attempts=7,next_attempt_at=NOW() WHERE id=$1`, deliveryID); err != nil {
		t.Fatal(err)
	}
	if err := deliverNotification(ctx, db, nil, deliveryID); err != nil {
		t.Fatalf("record exhausted notification retries: %v", err)
	}
	if err := db.QueryRow(ctx, `SELECT status FROM notification_deliveries WHERE id=$1`, deliveryID).Scan(&deliveryStatus); err != nil {
		t.Fatal(err)
	}
	if deliveryStatus != "failed" {
		t.Fatalf("exhausted notification status = %q, want failed", deliveryStatus)
	}
}
