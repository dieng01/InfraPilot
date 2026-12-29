package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type workerJob struct {
	ID          uuid.UUID
	Type        string
	Payload     json.RawMessage
	RetrySafe   bool
	Attempts    int
	MaxAttempts int
	LeaseToken  uuid.UUID
}

type workerJobHandler func(context.Context, json.RawMessage) (any, error)

type permanentJobError struct {
	err error
}

func (e permanentJobError) Error() string {
	return e.err.Error()
}

func (e permanentJobError) Unwrap() error {
	return e.err
}

func permanent(err error) error {
	return permanentJobError{err: err}
}

func processNextJob(ctx context.Context, db *pgxpool.Pool, handlers map[string]workerJobHandler) (bool, error) {
	job, err := claimNextJob(ctx, db)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("claim next worker job: %w", err)
	}
	return true, executeClaimedJob(ctx, db, job, handlers)
}

func claimNextJob(ctx context.Context, db *pgxpool.Pool, organizationIDs ...uuid.UUID) (workerJob, error) {
	var organizationID any
	if len(organizationIDs) > 0 {
		organizationID = organizationIDs[0]
	}
	var job workerJob
	err := db.QueryRow(ctx, `WITH candidate AS (
		SELECT id FROM jobs
		WHERE execution_target='worker' AND status IN ('pending','queued')
			AND available_at<=NOW() AND attempts<max_attempts
			AND ($1::uuid IS NULL OR organization_id=$1)
		ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1
	)
	UPDATE jobs SET status='running',attempts=attempts+1,lease_until=NOW()+INTERVAL '5 minutes',
		lease_token=gen_random_uuid(),updated_at=NOW()
	FROM candidate WHERE jobs.id=candidate.id
	RETURNING jobs.id,jobs.type,jobs.payload,jobs.retry_safe,jobs.attempts,jobs.max_attempts,jobs.lease_token`,
		organizationID).Scan(&job.ID, &job.Type, &job.Payload, &job.RetrySafe, &job.Attempts, &job.MaxAttempts, &job.LeaseToken)
	return job, err
}

func executeClaimedJob(ctx context.Context, db *pgxpool.Pool, job workerJob, handlers map[string]workerJobHandler) error {
	handler, exists := handlers[job.Type]
	if !exists {
		return finishJobFailure(ctx, db, job, permanent(fmt.Errorf("no worker handler registered for job type %q", job.Type)))
	}

	handlerCtx, cancel := context.WithTimeout(ctx, jobExecutionTimeout(job.Type))
	defer cancel()
	finished := make(chan struct{})
	heartbeatDone := make(chan struct{})
	heartbeatErr := make(chan error, 1)
	go renewWorkerLease(handlerCtx, db, job, finished, heartbeatDone, heartbeatErr, cancel)
	result, err := handler(handlerCtx, job.Payload)
	close(finished)
	<-heartbeatDone
	select {
	case leaseErr := <-heartbeatErr:
		if err == nil {
			err = leaseErr
		}
	default:
	}
	if err != nil {
		return finishJobFailure(ctx, db, job, err)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return finishJobFailure(ctx, db, job, permanent(fmt.Errorf("encode worker job result: %w", err)))
	}
	if len(encoded) > 256*1024 {
		return finishJobFailure(ctx, db, job, permanent(errors.New("worker job result exceeds 256 KiB limit")))
	}
	command, err := db.Exec(ctx, `UPDATE jobs SET status='succeeded',result=$3,error_message=NULL,
		lease_until=NULL,lease_token=NULL,updated_at=NOW()
		WHERE id=$1 AND status='running' AND lease_token=$2`, job.ID, job.LeaseToken, encoded)
	if err != nil {
		return fmt.Errorf("save successful worker job result %s: %w", job.ID, err)
	}
	if command.RowsAffected() != 1 {
		return fmt.Errorf("worker job %s lease was lost before completion", job.ID)
	}
	return nil
}

func jobExecutionTimeout(jobType string) time.Duration {
	switch jobType {
	case "backup.create", "backup.verify", "backup.retention":
		return 2 * time.Hour
	case "workflow.run":
		return 15 * time.Minute
	case "monitor.check":
		return 4 * time.Minute
	default:
		return 2 * time.Minute
	}
}

func renewWorkerLease(
	ctx context.Context,
	db *pgxpool.Pool,
	job workerJob,
	finished <-chan struct{},
	done chan<- struct{},
	renewalErr chan<- error,
	cancel context.CancelFunc,
) {
	defer close(done)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-finished:
			return
		case <-ctx.Done():
			return
		case <-ticker.C:
			command, err := db.Exec(ctx, `UPDATE jobs SET lease_until=NOW()+INTERVAL '5 minutes',updated_at=NOW()
				WHERE id=$1 AND status='running' AND lease_token=$2`, job.ID, job.LeaseToken)
			if err == nil && command.RowsAffected() == 1 {
				continue
			}
			if err == nil {
				err = fmt.Errorf("worker job %s lease was lost", job.ID)
			} else {
				err = fmt.Errorf("renew worker job %s lease: %w", job.ID, err)
			}
			select {
			case renewalErr <- err:
			default:
			}
			cancel()
			return
		}
	}
}

func finishJobFailure(ctx context.Context, db *pgxpool.Pool, job workerJob, jobErr error) error {
	message := strings.TrimSpace(jobErr.Error())
	if len(message) > 4096 {
		message = message[:4096]
	}
	var permanentErr permanentJobError
	retry := job.RetrySafe && job.Attempts < job.MaxAttempts && !errors.As(jobErr, &permanentErr)
	status := "failed"
	delay := time.Duration(0)
	if retry {
		status = "pending"
		delay = retryDelay(job.Attempts)
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin worker job failure update %s: %w", job.ID, err)
	}
	defer tx.Rollback(ctx)
	command, err := tx.Exec(ctx, `UPDATE jobs SET status=$3,error_message=$4,available_at=NOW()+$5::interval,
		lease_until=NULL,lease_token=NULL,updated_at=NOW()
		WHERE id=$1 AND status='running' AND lease_token=$2`,
		job.ID, job.LeaseToken, status, message, delay.String())
	if err != nil {
		return fmt.Errorf("save worker job failure %s: %w", job.ID, err)
	}
	if command.RowsAffected() != 1 {
		return fmt.Errorf("worker job %s lease was lost while recording failure", job.ID)
	}
	if status == "failed" {
		if err := failBusinessJob(ctx, tx, job.Type, job.Payload, message); err != nil {
			return fmt.Errorf("mark %s job failed: %w", job.Type, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit worker job failure %s: %w", job.ID, err)
	}
	return nil
}

func retryDelay(attempt int) time.Duration {
	exponent := math.Min(float64(attempt), 6)
	return time.Second * time.Duration(math.Pow(2, exponent))
}

func recoverExpiredJobs(ctx context.Context, db *pgxpool.Pool) error {
	tx, err := db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin worker lease recovery: %w", err)
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `UPDATE jobs SET
		status=CASE WHEN retry_safe AND attempts<max_attempts THEN 'pending' ELSE 'failed' END,
		available_at=CASE WHEN retry_safe AND attempts<max_attempts
			THEN NOW()+make_interval(secs=>power(2,LEAST(attempts,6))::integer) ELSE NOW() END,
		error_message=CASE WHEN retry_safe AND attempts<max_attempts THEN error_message ELSE 'worker lease expired after maximum attempts' END,
		lease_until=NULL,lease_token=NULL,updated_at=NOW()
		WHERE execution_target='worker' AND status='running' AND lease_until<NOW()
		RETURNING type,payload,status,error_message`)
	if err != nil {
		return fmt.Errorf("recover expired worker jobs: %w", err)
	}
	type recoveredJob struct {
		jobType, status, message string
		payload                  []byte
	}
	var recovered []recoveredJob
	for rows.Next() {
		var job recoveredJob
		if err := rows.Scan(&job.jobType, &job.payload, &job.status, &job.message); err != nil {
			rows.Close()
			return fmt.Errorf("read recovered worker job: %w", err)
		}
		recovered = append(recovered, job)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("read recovered worker jobs: %w", err)
	}
	rows.Close()
	for _, job := range recovered {
		if job.status == "failed" {
			if err := failBusinessJob(ctx, tx, job.jobType, job.payload, job.message); err != nil {
				return fmt.Errorf("mark expired %s job failed: %w", job.jobType, err)
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit worker lease recovery: %w", err)
	}
	return nil
}

func failBusinessJob(ctx context.Context, tx pgx.Tx, jobType string, payload []byte, message string) error {
	switch jobType {
	case "deployment.dispatch":
		return failDeploymentDispatch(ctx, tx, payload, message)
	case "backup.create":
		var input struct {
			BackupID string `json:"backup_id"`
		}
		if err := json.Unmarshal(payload, &input); err != nil {
			return fmt.Errorf("decode backup failure payload: %w", err)
		}
		backupID, err := uuid.Parse(input.BackupID)
		if err != nil {
			return errors.New("invalid backup ID in job payload")
		}
		_, err = tx.Exec(ctx, `UPDATE backup_runs SET status='failed',error_message=$2,completed_at=NOW()
			WHERE id=$1 AND status IN ('queued','running')`, backupID, message)
		return err
	case "workflow.run":
		var input struct {
			WorkflowRunID string `json:"workflow_run_id"`
		}
		if err := json.Unmarshal(payload, &input); err != nil {
			return fmt.Errorf("decode workflow failure payload: %w", err)
		}
		runID, err := uuid.Parse(input.WorkflowRunID)
		if err != nil {
			return errors.New("invalid workflow run ID in job payload")
		}
		_, err = tx.Exec(ctx, `UPDATE workflow_runs SET status='failed',error_message=$2,completed_at=NOW()
			WHERE id=$1 AND status IN ('queued','running')`, runID, message)
		return err
	default:
		return nil
	}
}

func failDeploymentDispatch(ctx context.Context, tx pgx.Tx, payload []byte, message string) error {
	var input struct {
		DeploymentID string `json:"deployment_id"`
	}
	if err := json.Unmarshal(payload, &input); err != nil {
		return fmt.Errorf("decode deployment dispatch payload: %w", err)
	}
	deploymentID, err := uuid.Parse(input.DeploymentID)
	if err != nil {
		return fmt.Errorf("invalid deployment ID in dispatch payload")
	}
	command, err := tx.Exec(ctx, `UPDATE deployments SET status='failed',error_message=$2,completed_at=NOW()
		WHERE id=$1 AND status IN ('queued','deploying')`, deploymentID, message)
	if err != nil {
		return err
	}
	if command.RowsAffected() == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO deployment_logs(deployment_id,level,message)
		VALUES($1,'error',$2)`, deploymentID, message); err != nil {
		return err
	}
	return nil
}
