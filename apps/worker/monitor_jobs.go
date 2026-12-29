package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infrapilot/infrapilot/internal/deploymentsecret"
	"github.com/infrapilot/infrapilot/internal/logredact"
	infrapilot_monitor "github.com/infrapilot/infrapilot/internal/monitor"
	"github.com/infrapilot/infrapilot/internal/safeoutbound"
)

func newMonitorJobHandlers(db *pgxpool.Pool, secretBox *deploymentsecret.Box) map[string]workerJobHandler {
	return map[string]workerJobHandler{
		"monitor.check": func(ctx context.Context, payload json.RawMessage) (any, error) {
			var input struct {
				MonitorID string `json:"monitor_id"`
			}
			if err := decodeWorkerPayload(payload, &input); err != nil {
				return nil, permanent(fmt.Errorf("invalid monitor.check payload: %w", err))
			}
			monitorID, err := uuid.Parse(input.MonitorID)
			if err != nil {
				return nil, permanent(errors.New("invalid monitor ID"))
			}
			return runMonitorCheck(ctx, db, monitorID)
		},
		"notification.deliver": func(ctx context.Context, payload json.RawMessage) (any, error) {
			var input struct {
				DeliveryID string `json:"delivery_id"`
			}
			if err := decodeWorkerPayload(payload, &input); err != nil {
				return nil, permanent(fmt.Errorf("invalid notification.deliver payload: %w", err))
			}
			deliveryID, err := uuid.Parse(input.DeliveryID)
			if err != nil {
				return nil, permanent(errors.New("invalid notification delivery ID"))
			}
			if err := deliverNotification(ctx, db, secretBox, deliveryID); err != nil {
				return nil, err
			}
			return map[string]string{"status": "processed"}, nil
		},
	}
}

func enqueueDueMonitors(ctx context.Context, db *pgxpool.Pool) error {
	tx, err := db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin monitor scheduling transaction: %w", err)
	}
	defer tx.Rollback(ctx)

	rows, err := tx.Query(ctx, `WITH due AS (
		SELECT id,organization_id,interval_seconds
		FROM monitors
		WHERE enabled=TRUE AND next_run_at<=NOW()
		ORDER BY next_run_at
		FOR UPDATE SKIP LOCKED
		LIMIT 200
	)
	UPDATE monitors m
	SET next_run_at=NOW()+(due.interval_seconds * INTERVAL '1 second'),updated_at=NOW()
	FROM due
	WHERE m.id=due.id
	RETURNING m.id,m.organization_id,date_trunc('minute',NOW())`)
	if err != nil {
		return fmt.Errorf("select due monitors: %w", err)
	}
	type dueMonitor struct {
		id, organizationID uuid.UUID
		slot               time.Time
	}
	var monitors []dueMonitor
	for rows.Next() {
		var item dueMonitor
		if err := rows.Scan(&item.id, &item.organizationID, &item.slot); err != nil {
			rows.Close()
			return fmt.Errorf("scan due monitor: %w", err)
		}
		monitors = append(monitors, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate due monitors: %w", err)
	}
	rows.Close()
	for _, item := range monitors {
		payload, err := json.Marshal(map[string]string{"monitor_id": item.id.String()})
		if err != nil {
			return fmt.Errorf("encode monitor job payload: %w", err)
		}
		idempotencyKey := fmt.Sprintf("monitor:%s:%s", item.id, item.slot.UTC().Format("200601021504"))
		if _, err := tx.Exec(ctx, `INSERT INTO jobs
			(organization_id,type,payload,status,idempotency_key,retry_safe,max_attempts)
			VALUES($1,'monitor.check',$2,'pending',$3,TRUE,2)
			ON CONFLICT (idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING`,
			item.organizationID, payload, idempotencyKey); err != nil {
			return fmt.Errorf("enqueue monitor check: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM monitor_checks WHERE checked_at<NOW()-INTERVAL '30 days'`); err != nil {
		return fmt.Errorf("prune monitor check history: %w", err)
	}
	if err := enqueueDueNotificationDeliveries(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit monitor scheduling transaction: %w", err)
	}
	return nil
}

func enqueueDueNotificationDeliveries(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT d.id,d.organization_id,d.attempts
		FROM notification_deliveries d
		WHERE d.status='pending' AND d.next_attempt_at<=NOW()
			AND NOT EXISTS (
				SELECT 1 FROM jobs j
				WHERE j.type='notification.deliver'
					AND j.payload->>'delivery_id'=d.id::text
					AND j.status IN ('pending','queued','running')
			)
		ORDER BY d.next_attempt_at FOR UPDATE OF d SKIP LOCKED LIMIT 100`)
	if err != nil {
		return fmt.Errorf("select due notification deliveries: %w", err)
	}
	type delivery struct {
		id, organizationID uuid.UUID
		attempts           int
	}
	var deliveries []delivery
	for rows.Next() {
		var item delivery
		if err := rows.Scan(&item.id, &item.organizationID, &item.attempts); err != nil {
			rows.Close()
			return fmt.Errorf("scan due notification delivery: %w", err)
		}
		deliveries = append(deliveries, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate notification deliveries: %w", err)
	}
	rows.Close()
	for _, item := range deliveries {
		payload, err := json.Marshal(map[string]string{"delivery_id": item.id.String()})
		if err != nil {
			return fmt.Errorf("encode notification delivery job: %w", err)
		}
		key := fmt.Sprintf("notification:%s:%d", item.id, time.Now().Unix()/10)
		if _, err := tx.Exec(ctx, `INSERT INTO jobs
			(organization_id,type,payload,status,idempotency_key,retry_safe,max_attempts)
			VALUES($1,'notification.deliver',$2,'pending',$3,TRUE,1)
			ON CONFLICT (idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING`,
			item.organizationID, payload, key); err != nil {
			return fmt.Errorf("enqueue notification delivery job: %w", err)
		}
	}
	return nil
}

func deliverNotification(ctx context.Context, db *pgxpool.Pool, secretBox *deploymentsecret.Box, deliveryID uuid.UUID) error {
	var organizationID, channelID uuid.UUID
	var encryptedURL, status string
	var payload []byte
	var attempts int
	var enabled bool
	err := db.QueryRow(ctx, `SELECT d.organization_id,d.channel_id,d.payload,d.status,d.attempts,
		c.encrypted_url,c.enabled
		FROM notification_deliveries d JOIN notification_channels c
			ON c.id=d.channel_id AND c.organization_id=d.organization_id
		WHERE d.id=$1`, deliveryID).Scan(
		&organizationID, &channelID, &payload, &status, &attempts, &encryptedURL, &enabled)
	if errors.Is(err, pgx.ErrNoRows) || status == "delivered" || status == "failed" {
		return nil
	}
	if err != nil {
		return fmt.Errorf("load notification delivery: %w", err)
	}
	if !enabled {
		if _, err := db.Exec(ctx, `UPDATE notification_deliveries SET status='failed',
			last_error='notification channel is disabled' WHERE id=$1 AND status='pending'`, deliveryID); err != nil {
			return fmt.Errorf("cancel disabled notification delivery: %w", err)
		}
		return nil
	}
	var deliveryErr error
	if secretBox == nil {
		deliveryErr = errors.New("notification encryption is not configured")
	}
	endpoint := ""
	if deliveryErr == nil {
		endpoint, deliveryErr = secretBox.Decrypt(encryptedURL,
			"notification:"+organizationID.String()+":"+channelID.String())
	}
	var client *http.Client
	if deliveryErr == nil {
		client, deliveryErr = safeoutbound.NewHTTPSClient(ctx, endpoint, 10*time.Second)
	}
	permanentFailure := false
	if deliveryErr == nil {
		var message struct {
			IncidentID string `json:"incident_id"`
			Title      string `json:"title"`
			Status     string `json:"status"`
			Summary    string `json:"summary"`
			Event      string `json:"event"`
		}
		if json.Unmarshal(payload, &message) != nil {
			deliveryErr = errors.New("stored notification payload is invalid")
			permanentFailure = true
		}
		if deliveryErr == nil {
			body, encodeErr := json.Marshal(map[string]string{
				"text":        message.Title + ": " + message.Status + " (" + message.Event + ")",
				"incident_id": message.IncidentID,
				"title":       message.Title,
				"status":      message.Status,
				"summary":     message.Summary,
				"event":       message.Event,
			})
			if encodeErr != nil {
				return fmt.Errorf("encode notification payload: %w", encodeErr)
			}
			request, requestErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(string(body)))
			if requestErr != nil {
				deliveryErr = errors.New("could not create notification request")
			} else {
				request.Header.Set("Content-Type", "application/json")
				response, requestErr := client.Do(request)
				if requestErr != nil {
					deliveryErr = errors.New("notification endpoint request failed")
				} else {
					_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1024))
					response.Body.Close()
					if response.StatusCode < 200 || response.StatusCode >= 300 {
						deliveryErr = fmt.Errorf("notification endpoint returned HTTP %d", response.StatusCode)
					}
				}
			}
		}
	}
	if deliveryErr != nil {
		nextAttempts := attempts + 1
		nextStatus := "pending"
		if nextAttempts >= 8 || permanentFailure {
			nextStatus = "failed"
		}
		delay := time.Duration(15*(1<<minInt(attempts, 7))) * time.Second
		if delay > time.Hour {
			delay = time.Hour
		}
		if _, updateErr := db.Exec(ctx, `UPDATE notification_deliveries
			SET status=$2,attempts=$3,next_attempt_at=NOW()+$4::interval,last_error=$5
			WHERE id=$1 AND status='pending' AND attempts=$6`,
			deliveryID, nextStatus, nextAttempts, delay.String(), logredact.String(deliveryErr.Error()), attempts); updateErr != nil {
			return fmt.Errorf("save notification delivery failure: %w", updateErr)
		}
		return nil
	}
	if _, err := db.Exec(ctx, `UPDATE notification_deliveries
		SET status='delivered',attempts=attempts+1,delivered_at=NOW(),last_error=NULL
		WHERE id=$1 AND status='pending' AND attempts=$2`, deliveryID, attempts); err != nil {
		return fmt.Errorf("save notification delivery success: %w", err)
	}
	return nil
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

func runMonitorCheck(ctx context.Context, db *pgxpool.Pool, monitorID uuid.UUID) (any, error) {
	var input infrapilot_monitor.Config
	var organizationID uuid.UUID
	var threshold int
	err := db.QueryRow(ctx, `SELECT organization_id,type,target,timeout_seconds,expected_status,
		COALESCE(expected_value,''),retries,failure_threshold
		FROM monitors WHERE id=$1 AND enabled=TRUE`, monitorID).Scan(
		&organizationID, &input.Type, &input.Target, &input.Timeout, &input.ExpectedStatus,
		&input.ExpectedValue, &input.Retries, &threshold)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, permanent(errors.New("monitor does not exist or is disabled"))
	}
	if err != nil {
		return nil, fmt.Errorf("load monitor configuration: %w", err)
	}
	input.Timeout *= time.Second
	result := infrapilot_monitor.Check(ctx, input)
	result.Error = logredact.String(result.Error)
	if len(result.Error) > 512 {
		result.Error = result.Error[:512]
	}
	if result.LatencyMS < 0 {
		result.LatencyMS = 0
	}
	return result, saveMonitorCheck(ctx, db, monitorID, organizationID, threshold, result)
}

func saveMonitorCheck(
	ctx context.Context,
	db *pgxpool.Pool,
	monitorID, organizationID uuid.UUID,
	threshold int,
	result infrapilot_monitor.Result,
) error {
	tx, err := db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin monitor result transaction: %w", err)
	}
	defer tx.Rollback(ctx)

	var failures int
	var previousStatus string
	if err := tx.QueryRow(ctx, `SELECT consecutive_failures,current_status FROM monitors
		WHERE id=$1 AND organization_id=$2 FOR UPDATE`, monitorID, organizationID).Scan(&failures, &previousStatus); err != nil {
		return fmt.Errorf("lock monitor for result: %w", err)
	}
	checkedAt := time.Now().UTC()
	if _, err := tx.Exec(ctx, `INSERT INTO monitor_checks
		(monitor_id,organization_id,status,latency_ms,response_status,error_message,checked_at)
		VALUES($1,$2,$3,$4,NULLIF($5,0),NULLIF($6,''),$7)`,
		monitorID, organizationID, result.Status, result.LatencyMS, result.ResponseStatus, result.Error, checkedAt); err != nil {
		return fmt.Errorf("save monitor check: %w", err)
	}
	if result.Status == "up" {
		failures = 0
	} else {
		failures++
	}
	if _, err := tx.Exec(ctx, `UPDATE monitors SET current_status=$3,consecutive_failures=$4,
		last_checked_at=$5,updated_at=NOW() WHERE id=$1 AND organization_id=$2`,
		monitorID, organizationID, result.Status, failures, checkedAt); err != nil {
		return fmt.Errorf("update monitor status: %w", err)
	}

	if result.Status == "down" && failures >= threshold {
		suppressed, err := monitorAlertSuppressed(ctx, tx, monitorID, organizationID, checkedAt)
		if err != nil {
			return err
		}
		if !suppressed {
			incidentID, created, err := openMonitorIncident(ctx, tx, monitorID, organizationID, result.Error)
			if err != nil {
				return err
			}
			if created {
				if err := recordIncidentEvent(ctx, tx, incidentID, nil, "opened", result.Error); err != nil {
					return err
				}
				if err := queueIncidentNotifications(ctx, tx, organizationID, incidentID, "opened"); err != nil {
					return err
				}
			}
		}
	}
	if result.Status == "up" && previousStatus == "down" {
		if err := resolveMonitorIncidents(ctx, tx, monitorID, organizationID); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit monitor result: %w", err)
	}
	return nil
}

func monitorAlertSuppressed(ctx context.Context, tx pgx.Tx, monitorID, organizationID uuid.UUID, at time.Time) (bool, error) {
	var suppressed bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM maintenance_windows w
		WHERE w.organization_id=$2 AND w.starts_at<=$3 AND w.ends_at>$3
			AND (
				NOT EXISTS (SELECT 1 FROM maintenance_window_monitors selected WHERE selected.window_id=w.id)
				OR EXISTS (SELECT 1 FROM maintenance_window_monitors selected
					WHERE selected.window_id=w.id AND selected.monitor_id=$1)
			)
	)`, monitorID, organizationID, at).Scan(&suppressed)
	if err != nil {
		return false, fmt.Errorf("check maintenance windows: %w", err)
	}
	return suppressed, nil
}

func openMonitorIncident(
	ctx context.Context,
	tx pgx.Tx,
	monitorID, organizationID uuid.UUID,
	message string,
) (uuid.UUID, bool, error) {
	var name string
	if err := tx.QueryRow(ctx, `SELECT name FROM monitors WHERE id=$1 AND organization_id=$2`,
		monitorID, organizationID).Scan(&name); err != nil {
		return uuid.Nil, false, fmt.Errorf("load monitor name for incident: %w", err)
	}
	title := "Monitor down: " + name
	if len(title) > 200 {
		title = title[:200]
	}
	message = strings.TrimSpace(message)
	if len(message) > 2000 {
		message = message[:2000]
	}
	incidentID := uuid.New()
	err := tx.QueryRow(ctx, `INSERT INTO incidents
		(id,organization_id,monitor_id,title,summary,severity,status)
		VALUES($1,$2,$3,$4,$5,'warning','open')
		ON CONFLICT (monitor_id) WHERE monitor_id IS NOT NULL AND status IN ('open','acknowledged') DO NOTHING
		RETURNING id`, incidentID, organizationID, monitorID, title, message).Scan(&incidentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("open monitor incident: %w", err)
	}
	return incidentID, true, nil
}

func resolveMonitorIncidents(ctx context.Context, tx pgx.Tx, monitorID, organizationID uuid.UUID) error {
	rows, err := tx.Query(ctx, `UPDATE incidents SET status='resolved',resolved_at=NOW(),updated_at=NOW()
		WHERE monitor_id=$1 AND organization_id=$2 AND status IN ('open','acknowledged')
		RETURNING id`, monitorID, organizationID)
	if err != nil {
		return fmt.Errorf("resolve recovered monitor incidents: %w", err)
	}
	var incidentIDs []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return fmt.Errorf("scan resolved monitor incident: %w", err)
		}
		incidentIDs = append(incidentIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate resolved monitor incidents: %w", err)
	}
	rows.Close()
	for _, incidentID := range incidentIDs {
		if err := recordIncidentEvent(ctx, tx, incidentID, nil, "resolved", "Monitor recovered"); err != nil {
			return err
		}
		if err := queueIncidentNotifications(ctx, tx, organizationID, incidentID, "resolved"); err != nil {
			return err
		}
	}
	return nil
}

func recordIncidentEvent(ctx context.Context, tx pgx.Tx, incidentID uuid.UUID, actorID *uuid.UUID, eventType, note string) error {
	note = strings.TrimSpace(note)
	if len(note) > 2000 {
		note = note[:2000]
	}
	if _, err := tx.Exec(ctx, `INSERT INTO incident_events(incident_id,actor_id,event_type,note)
		VALUES($1,$2,$3,$4)`, incidentID, actorID, eventType, note); err != nil {
		return fmt.Errorf("record incident timeline event: %w", err)
	}
	return nil
}

func queueIncidentNotifications(ctx context.Context, tx pgx.Tx, organizationID, incidentID uuid.UUID, eventType string) error {
	var title, status, summary string
	if err := tx.QueryRow(ctx, `SELECT title,status,summary FROM incidents
		WHERE id=$1 AND organization_id=$2`, incidentID, organizationID).Scan(&title, &status, &summary); err != nil {
		return fmt.Errorf("load incident notification: %w", err)
	}
	payload, err := json.Marshal(map[string]string{
		"incident_id": incidentID.String(), "title": title, "status": status,
		"summary": summary, "event": eventType,
	})
	if err != nil {
		return fmt.Errorf("encode incident notification: %w", err)
	}
	rows, err := tx.Query(ctx, `INSERT INTO notification_deliveries
		(organization_id,channel_id,incident_id,event_type,payload)
		SELECT $1,id,$2,$3,$4 FROM notification_channels
		WHERE organization_id=$1 AND enabled=TRUE
		RETURNING id`, organizationID, incidentID, eventType, payload)
	if err != nil {
		return fmt.Errorf("create incident notifications: %w", err)
	}
	var deliveryIDs []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return fmt.Errorf("scan notification delivery: %w", err)
		}
		deliveryIDs = append(deliveryIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate notification deliveries: %w", err)
	}
	rows.Close()
	for _, id := range deliveryIDs {
		jobPayload, err := json.Marshal(map[string]string{"delivery_id": id.String()})
		if err != nil {
			return fmt.Errorf("encode notification job: %w", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO jobs
			(organization_id,type,payload,status,idempotency_key,retry_safe,max_attempts)
			VALUES($1,'notification.deliver',$2,'pending',$3,TRUE,1)`,
			organizationID, jobPayload, "notification:"+id.String()+":0"); err != nil {
			return fmt.Errorf("enqueue notification delivery: %w", err)
		}
	}
	return nil
}
