package runner

import (
	"context"
	"encoding/json"
	"log"
	"log/slog"
	"sync"
	"time"

	"github.com/infrapilot/infrapilot/agent/collector"
	"github.com/infrapilot/infrapilot/agent/config"
	"github.com/infrapilot/infrapilot/agent/executor"
	"github.com/infrapilot/infrapilot/agent/telemetry"
	"github.com/infrapilot/infrapilot/agent/transport"
)

type Agent struct {
	config    config.Config
	inventory collector.Inventory
	client    *transport.Client
	executor  *executor.Registry
	logger    *slog.Logger
	logBuffer *telemetry.Buffer
}

func New(cfg config.Config, inventory collector.Inventory, client *transport.Client, registry *executor.Registry, logger *slog.Logger, logBuffer *telemetry.Buffer) *Agent {
	if logger == nil {
		logger = slog.Default()
	}
	return &Agent{config: cfg, inventory: inventory, client: client, executor: registry, logger: logger, logBuffer: logBuffer}
}

func (a *Agent) Run(ctx context.Context) error {
	var workers sync.WaitGroup
	workers.Add(6)
	go func() {
		defer workers.Done()
		a.runHeartbeats(ctx)
	}()
	go func() {
		defer workers.Done()
		a.runMetrics(ctx)
	}()
	go func() {
		defer workers.Done()
		a.runJobs(ctx)
	}()
	go func() {
		defer workers.Done()
		a.runCredentialRenewal(ctx)
	}()
	go func() {
		defer workers.Done()
		a.runLogBatch(ctx)
	}()
	go func() {
		defer workers.Done()
		a.runHostLogCollection(ctx)
	}()
	<-ctx.Done()
	workers.Wait()
	return nil
}

func (a *Agent) runHostLogCollection(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		a.collectHostLogs(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (a *Agent) collectHostLogs(ctx context.Context) {
	collectCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	result, err := a.executor.Execute(collectCtx, executor.Job{
		Type: "server.logs.collect", Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		a.logger.Warn("collect host logs failed", "error", err)
		return
	}
	var batch struct {
		Entries []telemetry.Entry `json:"entries"`
	}
	if err := json.Unmarshal(result, &batch); err != nil {
		a.logger.Warn("decode host log batch failed", "error", err)
		return
	}
	if len(batch.Entries) == 0 {
		return
	}
	for start := 0; start < len(batch.Entries); start += telemetry.MaxLogBatchEntries {
		end := start + telemetry.MaxLogBatchEntries
		if end > len(batch.Entries) {
			end = len(batch.Entries)
		}
		if err := a.client.SubmitLogs(collectCtx, batch.Entries[start:end]); err != nil {
			a.logger.Warn("submit host log batch failed", "error", err)
			return
		}
	}
}

func (a *Agent) runLogBatch(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			flushCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if err := a.flushAgentLogs(flushCtx); err != nil {
				a.logger.Error("final agent log batch failed", "error", err)
			}
			cancel()
			return
		case <-ticker.C:
		}
		if a.logBuffer == nil {
			continue
		}
		sendCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := a.flushAgentLogs(sendCtx)
		cancel()
		if err != nil {
			a.logger.Error("submit agent log batch failed", "error", err)
		}
	}
}

func (a *Agent) flushAgentLogs(ctx context.Context) error {
	if a.logBuffer == nil {
		return nil
	}
	a.logBuffer.DiscardInvalidTimestamps(time.Now().UTC())
	if dropped := a.logBuffer.TakeDropped(); dropped > 0 {
		log.Printf("agent log buffer reached capacity; dropped %d entries", dropped)
	}
	for batchIndex := 0; batchIndex < telemetry.LogBufferCapacity/telemetry.MaxLogBatchEntries; batchIndex++ {
		batch := a.logBuffer.Batch()
		if len(batch) == 0 {
			return nil
		}
		if err := a.client.SubmitLogs(ctx, batch); err != nil {
			return err
		}
		a.logBuffer.Ack(len(batch))
	}
	return nil
}

func (a *Agent) runCredentialRenewal(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		needsRenewal, err := a.client.NeedsRenewal(time.Now())
		if err != nil {
			a.logger.Error("check agent certificate renewal status failed", "error", err)
		} else if needsRenewal {
			renewCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
			err := a.client.Renew(renewCtx)
			cancel()
			if err != nil {
				a.logger.Error("agent certificate renewal failed", "error", err)
			} else {
				a.logger.Info("agent certificate renewed", "server_id", a.client.ServerID())
			}
		}
		timer.Reset(6 * time.Hour)
	}
}

func (a *Agent) runHeartbeats(ctx context.Context) {
	a.sendHeartbeat(ctx)
	ticker := time.NewTicker(a.config.HeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.sendHeartbeat(ctx)
		}
	}
}

func (a *Agent) sendHeartbeat(ctx context.Context) {
	if err := a.client.Heartbeat(ctx, a.inventory); err != nil {
		a.logger.Error("agent heartbeat failed", "error", err)
	}
}

func (a *Agent) runMetrics(ctx context.Context) {
	a.sendMetrics(ctx)
	ticker := time.NewTicker(a.config.MetricsInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.sendMetrics(ctx)
		}
	}
}

func (a *Agent) sendMetrics(ctx context.Context) {
	collectCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	metrics, err := collector.Collect(collectCtx, a.config.RootPath)
	if err != nil {
		a.logger.Error("collect server metrics failed", "error", err)
		return
	}
	if err := a.client.SubmitMetrics(ctx, metrics); err != nil {
		a.logger.Error("submit server metrics failed", "error", err)
	}
}

func (a *Agent) runJobs(ctx context.Context) {
	ticker := time.NewTicker(a.config.PollInterval)
	defer ticker.Stop()
	for {
		if err := a.pollAndExecute(ctx); err != nil && ctx.Err() == nil {
			a.logger.Error("agent job poll failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (a *Agent) pollAndExecute(ctx context.Context) error {
	jobCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	job, err := a.client.Poll(jobCtx)
	cancel()
	if err != nil || job == nil {
		return err
	}
	if err := a.client.Acknowledge(ctx, job.ID, job.LeaseToken); err != nil {
		return err
	}
	result, executionErr := a.executor.Execute(ctx, executor.Job{
		ID:      job.ID,
		Type:    job.Type,
		Payload: job.Payload,
	})
	if err := a.client.Complete(ctx, job.ID, job.LeaseToken, result, executionErr); err != nil {
		return err
	}
	if executionErr != nil {
		a.logger.Error("agent job failed", "job_id", job.ID, "job_type", job.Type, "error", executionErr)
	} else {
		a.logger.Info("agent job completed", "job_id", job.ID, "job_type", job.Type)
	}
	return nil
}
