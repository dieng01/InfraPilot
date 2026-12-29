package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/infrapilot/infrapilot/internal/deploymentsecret"
	"github.com/infrapilot/infrapilot/internal/platform/database"
	infrapilot_redis "github.com/infrapilot/infrapilot/internal/platform/redis"
)

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		db, err := pgxpool.New(ctx, env("DATABASE_URL", "postgres://infrapilot:infrapilot@localhost:5432/infrapilot?sslmode=disable"))
		if err != nil {
			log.Printf("worker health check failed: %v", err)
			os.Exit(1)
		}
		defer db.Close()
		if err := db.Ping(ctx); err != nil {
			log.Printf("worker health check failed: %v", err)
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	databaseURL := env("DATABASE_URL", "postgres://infrapilot:infrapilot@localhost:5432/infrapilot?sslmode=disable")
	db, err := database.Connect(ctx, databaseURL)
	if err != nil {
		log.Fatalf("database connection failed: %v", err)
	}
	defer db.Close()

	redisClient := infrapilot_redis.New(env("REDIS_URL", "redis://localhost:6379"))
	defer redisClient.Close()
	backupStore, err := newBackupStoreFromEnv()
	if err != nil {
		log.Fatalf("configure backup storage: %v", err)
	}
	retentionDays, err := strconv.Atoi(env("BACKUP_RETENTION_DAYS", "7"))
	if err != nil || retentionDays < 1 || retentionDays > 365 {
		log.Fatalf("BACKUP_RETENTION_DAYS must be between 1 and 365")
	}
	log.Printf("InfraPilot worker started")
	var notificationSecrets *deploymentsecret.Box
	if encryptionKey := os.Getenv("DEPLOYMENT_ENCRYPTION_KEY"); encryptionKey != "" {
		notificationSecrets, err = deploymentsecret.NewFromBase64(encryptionKey)
		if err != nil {
			log.Fatalf("configure notification encryption: %v", err)
		}
	}

	handlers := map[string]workerJobHandler{
		"deployment.dispatch": newDeploymentDispatchHandler(db),
	}
	for jobType, handler := range newBackupJobHandlers(db, backupStore, databaseURL) {
		handlers[jobType] = handler
	}
	for jobType, handler := range newWorkflowJobHandlers(db, backupStore) {
		handlers[jobType] = handler
	}
	for jobType, handler := range newMonitorJobHandlers(db, notificationSecrets) {
		handlers[jobType] = handler
	}
	go dispatchOutbox(ctx, db, redisClient)
	go scheduleOperationalJobs(ctx, db, backupStore, time.Duration(retentionDays)*24*time.Hour)
	go scheduleMonitorJobs(ctx, db)
	for {
		if err := recoverExpiredJobs(ctx, db); err != nil {
			log.Printf("worker lease recovery failed: %v", err)
		}
		processed, err := processNextJob(ctx, db, handlers)
		if err != nil {
			log.Printf("worker job execution failed: %v", err)
		}
		if processed {
			continue
		}
		_, err = redisClient.BRPop(ctx, 5*time.Second, "infrapilot:worker:jobs").Result()
		if err != nil && !errors.Is(err, redis.Nil) && ctx.Err() == nil {
			log.Printf("worker queue notification failed; database polling remains active: %v", err)
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
	}
}

func scheduleMonitorJobs(ctx context.Context, db *pgxpool.Pool) {
	schedule := func() {
		if err := enqueueDueMonitors(ctx, db); err != nil && ctx.Err() == nil {
			log.Printf("monitor checks could not be scheduled: %v", err)
		}
	}
	schedule()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			schedule()
		}
	}
}

func scheduleOperationalJobs(ctx context.Context, db *pgxpool.Pool, store backupObjectStore, retention time.Duration) {
	schedule := func() {
		if err := enqueueScheduledJobs(ctx, db, store, retention); err != nil && ctx.Err() == nil {
			log.Printf("scheduled operational jobs could not be persisted: %v", err)
		}
	}
	schedule()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			schedule()
		}
	}
}

func dispatchOutbox(ctx context.Context, db *pgxpool.Pool, redisClient *redis.Client) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		rows, err := db.Query(ctx, `SELECT o.id,o.aggregate_id,COALESCE(j.status,''),COALESCE(j.execution_target,'')
			FROM outbox o LEFT JOIN jobs j ON j.id=o.aggregate_id
			WHERE o.delivered_at IS NULL ORDER BY o.created_at LIMIT 50`)
		if err != nil {
			log.Printf("outbox query failed: %v", err)
			continue
		}
		var items []struct {
			id, jobID, status, target string
		}
		for rows.Next() {
			var id, jobID, status, target string
			if err := rows.Scan(&id, &jobID, &status, &target); err != nil {
				log.Printf("outbox row scan failed: %v", err)
				continue
			}
			items = append(items, struct {
				id, jobID, status, target string
			}{id, jobID, status, target})
		}
		if err := rows.Err(); err != nil {
			log.Printf("outbox row iteration failed: %v", err)
		}
		rows.Close()
		for _, item := range items {
			if item.status != "pending" && item.status != "queued" || item.target != "worker" {
				if _, err := db.Exec(ctx, `UPDATE outbox SET delivered_at=NOW() WHERE id=$1 AND delivered_at IS NULL`, item.id); err != nil {
					log.Printf("outbox acknowledgement failed for job %s: %v", item.jobID, err)
				}
				continue
			}
			if err := redisClient.LPush(ctx, "infrapilot:worker:jobs", item.jobID).Err(); err != nil {
				log.Printf("outbox delivery failed for job %s: %v", item.jobID, err)
				continue
			}
			if _, err := db.Exec(ctx, `UPDATE outbox SET delivered_at=NOW(),attempts=attempts+1
				WHERE id=$1 AND delivered_at IS NULL`, item.id); err != nil {
				log.Printf("outbox acknowledgement failed for job %s: %v", item.jobID, err)
			}
		}
	}
}
