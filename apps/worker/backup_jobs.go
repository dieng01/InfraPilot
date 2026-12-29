package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

type backupObjectStore interface {
	bucketName() string
	ensureBucket(context.Context) error
	uploadPostgresDump(context.Context, string, string) (int64, string, error)
	verify(context.Context, string, int64, string) error
	remove(context.Context, string) error
}

func (s *minioBackupStore) bucketName() string {
	return s.bucket
}

type minioBackupStore struct {
	client *minio.Client
	bucket string
}

type uploadResult struct {
	info minio.UploadInfo
	err  error
}

type boundedBuffer struct {
	limit int
	data  []byte
}

func (b *boundedBuffer) Write(value []byte) (int, error) {
	length := len(value)
	remaining := b.limit - len(b.data)
	if remaining > 0 {
		if remaining > length {
			remaining = length
		}
		b.data = append(b.data, value[:remaining]...)
	}
	return length, nil
}

func (b *boundedBuffer) String() string {
	return string(b.data)
}

func newBackupStoreFromEnv() (backupObjectStore, error) {
	endpoint := strings.TrimSpace(os.Getenv("S3_ENDPOINT"))
	accessKey := os.Getenv("S3_ACCESS_KEY")
	secretKey := os.Getenv("S3_SECRET_KEY")
	bucket := strings.TrimSpace(os.Getenv("S3_BUCKET"))
	if endpoint == "" && accessKey == "" && secretKey == "" && bucket == "" {
		return nil, nil
	}
	if endpoint == "" || accessKey == "" || secretKey == "" || bucket == "" {
		return nil, errors.New("S3_ENDPOINT, S3_ACCESS_KEY, S3_SECRET_KEY, and S3_BUCKET must be configured together")
	}
	secure, err := strconv.ParseBool(env("S3_USE_SSL", "false"))
	if err != nil {
		return nil, fmt.Errorf("parse S3_USE_SSL: %w", err)
	}
	client, err := minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(accessKey, secretKey, ""),
		Secure: secure,
	})
	if err != nil {
		return nil, fmt.Errorf("configure S3-compatible storage: %w", err)
	}
	return &minioBackupStore{client: client, bucket: bucket}, nil
}

func (s *minioBackupStore) ensureBucket(ctx context.Context) error {
	exists, err := s.client.BucketExists(ctx, s.bucket)
	if err != nil {
		return fmt.Errorf("check backup bucket: %w", err)
	}
	if exists {
		return nil
	}
	if err := s.client.MakeBucket(ctx, s.bucket, minio.MakeBucketOptions{}); err != nil {
		exists, checkErr := s.client.BucketExists(ctx, s.bucket)
		if checkErr == nil && exists {
			return nil
		}
		return fmt.Errorf("create backup bucket: %w", err)
	}
	return nil
}

func (s *minioBackupStore) uploadPostgresDump(ctx context.Context, databaseURL, objectKey string) (int64, string, error) {
	if err := s.ensureBucket(ctx); err != nil {
		return 0, "", err
	}
	pgEnvironment, err := postgresEnvironment(databaseURL)
	if err != nil {
		return 0, "", err
	}
	dumpCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	command := exec.CommandContext(dumpCtx, "pg_dump", "--format=custom", "--no-owner", "--no-acl")
	command.Env = append(os.Environ(), pgEnvironment...)
	stderr := &boundedBuffer{limit: 16 * 1024}
	command.Stderr = stderr
	output, err := command.StdoutPipe()
	if err != nil {
		return 0, "", fmt.Errorf("open pg_dump output: %w", err)
	}
	if err := command.Start(); err != nil {
		return 0, "", fmt.Errorf("start pg_dump: %w", err)
	}

	hasher := sha256.New()
	uploaded := make(chan uploadResult, 1)
	go func() {
		info, uploadErr := s.client.PutObject(ctx, s.bucket, objectKey, io.TeeReader(output, hasher), -1,
			minio.PutObjectOptions{PartSize: 16 * 1024 * 1024, ContentType: "application/octet-stream"})
		if uploadErr != nil {
			cancel()
		}
		uploaded <- uploadResult{info: info, err: uploadErr}
	}()
	result := <-uploaded
	dumpErr := command.Wait()
	if result.err != nil {
		return 0, "", removeFailedBackupObject(ctx, s, objectKey, fmt.Errorf("upload PostgreSQL dump: %w", result.err))
	}
	if dumpErr != nil {
		err := fmt.Errorf("pg_dump failed: %w: %s", dumpErr, strings.TrimSpace(stderr.String()))
		return 0, "", removeFailedBackupObject(ctx, s, objectKey, err)
	}
	checksum := hex.EncodeToString(hasher.Sum(nil))
	if err := s.verify(ctx, objectKey, result.info.Size, checksum); err != nil {
		return 0, "", removeFailedBackupObject(ctx, s, objectKey, fmt.Errorf("verify uploaded PostgreSQL dump: %w", err))
	}
	return result.info.Size, checksum, nil
}

func removeFailedBackupObject(ctx context.Context, store backupObjectStore, objectKey string, cause error) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := store.remove(cleanupCtx, objectKey); err != nil {
		return fmt.Errorf("%w; remove partial backup object: %v", cause, err)
	}
	return cause
}

func (s *minioBackupStore) verify(ctx context.Context, objectKey string, expectedSize int64, expectedChecksum string) error {
	object, err := s.client.GetObject(ctx, s.bucket, objectKey, minio.GetObjectOptions{})
	if err != nil {
		return fmt.Errorf("open backup object: %w", err)
	}
	defer object.Close()
	info, err := object.Stat()
	if err != nil {
		return fmt.Errorf("stat backup object: %w", err)
	}
	if info.Size != expectedSize {
		return fmt.Errorf("backup size mismatch: stored %d, expected %d", info.Size, expectedSize)
	}
	hasher := sha256.New()
	copied, err := io.Copy(hasher, io.LimitReader(object, expectedSize+1))
	if err != nil {
		return fmt.Errorf("read backup object: %w", err)
	}
	if copied != expectedSize || hex.EncodeToString(hasher.Sum(nil)) != expectedChecksum {
		return errors.New("backup checksum mismatch")
	}
	return nil
}

func (s *minioBackupStore) remove(ctx context.Context, objectKey string) error {
	if err := s.client.RemoveObject(ctx, s.bucket, objectKey, minio.RemoveObjectOptions{}); err != nil {
		return fmt.Errorf("remove backup object: %w", err)
	}
	return nil
}

func postgresEnvironment(databaseURL string) ([]string, error) {
	parsed, err := url.Parse(databaseURL)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") || parsed.Hostname() == "" {
		return nil, errors.New("DATABASE_URL must be a PostgreSQL URL")
	}
	username := ""
	password := ""
	if parsed.User != nil {
		username = parsed.User.Username()
		password, _ = parsed.User.Password()
	}
	databaseName := strings.TrimPrefix(parsed.Path, "/")
	if username == "" || databaseName == "" {
		return nil, errors.New("DATABASE_URL must include a database name and username")
	}
	port := parsed.Port()
	if port == "" {
		port = "5432"
	}
	if _, err := strconv.Atoi(port); err != nil {
		return nil, errors.New("DATABASE_URL has an invalid PostgreSQL port")
	}
	sslMode := parsed.Query().Get("sslmode")
	if sslMode == "" {
		sslMode = "prefer"
	}
	return []string{
		"PGHOST=" + parsed.Hostname(),
		"PGPORT=" + port,
		"PGUSER=" + username,
		"PGPASSWORD=" + password,
		"PGDATABASE=" + databaseName,
		"PGSSLMODE=" + sslMode,
	}, nil
}

func newBackupJobHandlers(db *pgxpool.Pool, store backupObjectStore, databaseURL string) map[string]workerJobHandler {
	return map[string]workerJobHandler{
		"backup.create": func(ctx context.Context, payload json.RawMessage) (any, error) {
			var input struct {
				BackupID string `json:"backup_id"`
			}
			if err := decodeWorkerPayload(payload, &input); err != nil {
				return nil, permanent(fmt.Errorf("invalid backup.create payload: %w", err))
			}
			backupID, err := uuid.Parse(input.BackupID)
			if err != nil {
				return nil, permanent(errors.New("invalid backup ID"))
			}
			if store == nil {
				return nil, errors.New("S3-compatible backup storage is not configured")
			}
			var status, objectKey string
			err = db.QueryRow(ctx, `SELECT status,object_key FROM backup_runs WHERE id=$1`, backupID).Scan(&status, &objectKey)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, permanent(errors.New("backup run does not exist"))
			}
			if err != nil {
				return nil, fmt.Errorf("load backup run: %w", err)
			}
			if status == "succeeded" {
				return map[string]any{"backup_id": backupID, "status": status}, nil
			}
			if status != "queued" && status != "running" {
				return nil, permanent(fmt.Errorf("backup run cannot start from status %q", status))
			}
			if _, err := db.Exec(ctx, `UPDATE backup_runs SET status='running',started_at=COALESCE(started_at,NOW()),
				error_message=NULL WHERE id=$1`, backupID); err != nil {
				return nil, fmt.Errorf("mark backup run as running: %w", err)
			}
			size, checksum, err := store.uploadPostgresDump(ctx, databaseURL, objectKey)
			if err != nil {
				_, updateErr := db.Exec(ctx, `UPDATE backup_runs SET error_message=$2 WHERE id=$1`,
					backupID, boundedError(err.Error(), 4096))
				if updateErr != nil {
					return nil, fmt.Errorf("%w; record backup error: %v", err, updateErr)
				}
				return nil, err
			}
			command, err := db.Exec(ctx, `UPDATE backup_runs SET status='succeeded',size_bytes=$2,
				checksum_sha256=$3,error_message=NULL,completed_at=NOW(),verified_at=NOW()
				WHERE id=$1 AND status='running'`, backupID, size, checksum)
			if err != nil {
				return nil, fmt.Errorf("save completed backup metadata: %w", err)
			}
			if command.RowsAffected() != 1 {
				return nil, errors.New("backup run state changed before completion")
			}
			return map[string]any{
				"backup_id": backupID, "status": "succeeded", "size_bytes": size, "checksum_sha256": checksum,
			}, nil
		},
		"backup.verify": func(ctx context.Context, payload json.RawMessage) (any, error) {
			var input struct {
				BackupID string `json:"backup_id"`
			}
			if err := decodeWorkerPayload(payload, &input); err != nil {
				return nil, permanent(fmt.Errorf("invalid backup.verify payload: %w", err))
			}
			backupID, err := uuid.Parse(input.BackupID)
			if err != nil {
				return nil, permanent(errors.New("invalid backup ID"))
			}
			if store == nil {
				return nil, errors.New("S3-compatible backup storage is not configured")
			}
			var status, objectKey, checksum string
			var size int64
			err = db.QueryRow(ctx, `SELECT status,object_key,size_bytes,trim(checksum_sha256)
				FROM backup_runs WHERE id=$1`, backupID).Scan(&status, &objectKey, &size, &checksum)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, permanent(errors.New("backup run does not exist"))
			}
			if err != nil {
				return nil, fmt.Errorf("load backup metadata: %w", err)
			}
			if status != "succeeded" || size <= 0 || checksum == "" {
				return nil, permanent(errors.New("backup is not ready for verification"))
			}
			if err := store.verify(ctx, objectKey, size, checksum); err != nil {
				return nil, err
			}
			if _, err := db.Exec(ctx, `UPDATE backup_runs SET verified_at=NOW() WHERE id=$1`, backupID); err != nil {
				return nil, fmt.Errorf("save backup verification: %w", err)
			}
			return map[string]any{"backup_id": backupID, "verified": true}, nil
		},
		"backup.retention": func(ctx context.Context, _ json.RawMessage) (any, error) {
			if store == nil {
				return nil, errors.New("S3-compatible backup storage is not configured")
			}
			rows, err := db.Query(ctx, `SELECT id,object_key FROM backup_runs
				WHERE status IN ('succeeded','failed') AND expires_at<=NOW()
				ORDER BY expires_at LIMIT 100`)
			if err != nil {
				return nil, fmt.Errorf("load expired backups: %w", err)
			}
			type expiredBackup struct {
				id  uuid.UUID
				key string
			}
			expired := make([]expiredBackup, 0)
			for rows.Next() {
				var item expiredBackup
				if err := rows.Scan(&item.id, &item.key); err != nil {
					rows.Close()
					return nil, fmt.Errorf("read expired backup: %w", err)
				}
				expired = append(expired, item)
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return nil, fmt.Errorf("read expired backups: %w", err)
			}
			rows.Close()
			for _, backup := range expired {
				if err := store.remove(ctx, backup.key); err != nil {
					return nil, err
				}
				if _, err := db.Exec(ctx, `UPDATE backup_runs SET status='expired',expired_at=NOW()
					WHERE id=$1 AND status IN ('succeeded','failed')`, backup.id); err != nil {
					return nil, fmt.Errorf("mark backup expired: %w", err)
				}
			}
			return map[string]int{"expired": len(expired)}, nil
		},
		"maintenance.cleanup": func(ctx context.Context, _ json.RawMessage) (any, error) {
			tx, err := db.Begin(ctx)
			if err != nil {
				return nil, fmt.Errorf("begin retention cleanup: %w", err)
			}
			defer tx.Rollback(ctx)
			queries := []string{
				`DELETE FROM password_reset_tokens WHERE consumed_at<NOW()-INTERVAL '30 days' OR expires_at<NOW()-INTERVAL '30 days'`,
				`DELETE FROM auth_sessions WHERE revoked_at<NOW()-INTERVAL '30 days' OR expires_at<NOW()-INTERVAL '30 days'`,
				`DELETE FROM outbox WHERE delivered_at<NOW()-INTERVAL '7 days'`,
				`DELETE FROM workflow_runs WHERE status IN ('succeeded','failed','cancelled') AND completed_at<NOW()-INTERVAL '90 days'`,
				`DELETE FROM backup_runs WHERE status='expired' AND expired_at<NOW()-INTERVAL '90 days'`,
				`DELETE FROM jobs WHERE status IN ('succeeded','failed') AND updated_at<NOW()-INTERVAL '90 days'`,
				`DELETE FROM audit_logs WHERE created_at<NOW()-INTERVAL '365 days'`,
			}
			deleted := make(map[string]int64, len(queries))
			for _, query := range queries {
				command, err := tx.Exec(ctx, query)
				if err != nil {
					return nil, fmt.Errorf("apply retention cleanup: %w", err)
				}
				deleted[retentionTable(query)] = command.RowsAffected()
			}
			if err := tx.Commit(ctx); err != nil {
				return nil, fmt.Errorf("commit retention cleanup: %w", err)
			}
			return deleted, nil
		},
	}
}

func decodeWorkerPayload(payload json.RawMessage, destination any) error {
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return errors.New("payload must contain one JSON value")
	}
	return nil
}

func boundedError(value string, maxLength int) string {
	if len(value) > maxLength {
		return value[:maxLength]
	}
	return value
}

func retentionTable(query string) string {
	start := strings.Index(query, "FROM ")
	if start < 0 {
		return "unknown"
	}
	rest := query[start+len("FROM "):]
	end := strings.IndexAny(rest, " \t\n")
	if end < 0 {
		end = len(rest)
	}
	return rest[:end]
}

func enqueueScheduledJobs(ctx context.Context, db *pgxpool.Pool, store backupObjectStore, retention time.Duration) error {
	now := time.Now().UTC()
	date := now.Format("2006-01-02")
	if err := enqueuePlatformJob(ctx, db, "maintenance.cleanup", map[string]string{}, "maintenance.cleanup:"+date); err != nil {
		return err
	}
	if store == nil {
		log.Printf("scheduled PostgreSQL backup skipped: S3-compatible storage is not configured")
		return nil
	}
	if err := enqueuePlatformJob(ctx, db, "backup.retention", map[string]string{}, "backup.retention:"+date); err != nil {
		return err
	}
	backupID, jobID := uuid.New(), uuid.New()
	objectKey := "postgres/control-plane/" + date + "-" + backupID.String() + ".dump"
	payload, err := json.Marshal(map[string]string{"backup_id": backupID.String()})
	if err != nil {
		return fmt.Errorf("encode scheduled backup payload: %w", err)
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin scheduled backup: %w", err)
	}
	defer tx.Rollback(ctx)
	command, err := tx.Exec(ctx, `INSERT INTO jobs
		(id,organization_id,type,payload,status,retry_safe,execution_target,idempotency_key)
		VALUES($1,NULL,'backup.create',$2,'pending',TRUE,'worker',$3)
		ON CONFLICT (idempotency_key) WHERE organization_id IS NULL AND idempotency_key IS NOT NULL DO NOTHING`,
		jobID, payload, "backup.create:"+date)
	if err != nil {
		return fmt.Errorf("schedule PostgreSQL backup job: %w", err)
	}
	if command.RowsAffected() == 0 {
		return tx.Rollback(ctx)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO backup_runs(id,status,source,bucket,object_key,expires_at,job_id)
		VALUES($1,'queued','control_plane_postgres',$2,$3,NOW()+$4::interval,$5)`,
		backupID, storeBucket(store), objectKey, retention.String(), jobID); err != nil {
		return fmt.Errorf("create scheduled backup record: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO outbox(aggregate_type,aggregate_id,event_type,payload)
		VALUES('job',$1,'job.created',$2)`, jobID, payload); err != nil {
		return fmt.Errorf("create scheduled backup outbox event: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit scheduled backup: %w", err)
	}
	return nil
}

func enqueuePlatformJob(ctx context.Context, db *pgxpool.Pool, jobType string, payloadValue any, idempotencyKey string) error {
	payload, err := json.Marshal(payloadValue)
	if err != nil {
		return fmt.Errorf("encode %s payload: %w", jobType, err)
	}
	jobID := uuid.New()
	tx, err := db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin scheduling %s job: %w", jobType, err)
	}
	defer tx.Rollback(ctx)
	command, err := tx.Exec(ctx, `INSERT INTO jobs
		(id,organization_id,type,payload,status,retry_safe,execution_target,idempotency_key)
		VALUES($1,NULL,$2,$3,'pending',TRUE,'worker',$4)
		ON CONFLICT (idempotency_key) WHERE organization_id IS NULL AND idempotency_key IS NOT NULL DO NOTHING`,
		jobID, jobType, payload, idempotencyKey)
	if err != nil {
		return fmt.Errorf("schedule %s job: %w", jobType, err)
	}
	if command.RowsAffected() == 0 {
		return tx.Rollback(ctx)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO outbox(aggregate_type,aggregate_id,event_type,payload)
		VALUES('job',$1,'job.created',$2)`, jobID, payload); err != nil {
		return fmt.Errorf("create %s outbox event: %w", jobType, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit scheduled %s job: %w", jobType, err)
	}
	return nil
}

func storeBucket(store backupObjectStore) string {
	return store.bucketName()
}
