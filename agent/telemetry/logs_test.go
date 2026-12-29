package telemetry

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestBufferBoundsAndAcknowledgesOnlySentEntries(t *testing.T) {
	buffer := NewBuffer()
	for index := 0; index < LogBufferCapacity+5; index++ {
		if accepted := buffer.Add(Entry{
			Timestamp: time.Now().UTC(),
			Level:     "INFO",
			Source:    "untrusted-source",
			Message:   strings.Repeat("x", MaxLogMessageBytes+10),
		}); accepted != (index < LogBufferCapacity) {
			t.Fatalf("Add(%d) accepted = %t", index, accepted)
		}
	}
	if got := buffer.TakeDropped(); got != 5 {
		t.Fatalf("dropped entry count = %d, want 5", got)
	}
	batch := buffer.Batch()
	batchBytes, err := jsonSize(batch)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch) == 0 || len(batch) > MaxLogBatchEntries || batchBytes > MaxLogBatchBytes {
		t.Fatalf("batch limits exceeded: entries=%d bytes=%d", len(batch), batchBytes)
	}
	if len(batch[0].Message) != MaxLogMessageBytes || batch[0].Source != "agent" {
		t.Fatalf("entry bounds/source not enforced: message=%d source=%q", len(batch[0].Message), batch[0].Source)
	}
	buffer.Ack(len(batch))
	if remaining := buffer.Batch(); len(remaining) == 0 || len(remaining) > MaxLogBatchEntries {
		t.Fatalf("remaining batch size = %d, invalid", len(remaining))
	}
}

func TestHandlerRedactsMessagesAndStructuredAttributes(t *testing.T) {
	var output bytes.Buffer
	buffer := NewBuffer()
	logger := slog.New(NewHandler(slog.NewJSONHandler(&output, nil), buffer))
	logger.Info("password=hunter2 Authorization: Bearer abc.def.ghi",
		"api_token", "token-value",
		"metadata", map[string]any{"client_secret": "nested-secret", "state": "healthy"})

	for _, secret := range []string{"hunter2", "abc.def.ghi", "token-value", "nested-secret"} {
		if strings.Contains(output.String(), secret) {
			t.Errorf("log output contains sensitive value %q: %s", secret, output.String())
		}
	}
	if strings.Contains(buffer.Batch()[0].Message, "hunter2") || strings.Contains(buffer.Batch()[0].Message, "abc.def.ghi") {
		t.Fatal("buffered log message contains unredacted secret")
	}
	if !strings.Contains(output.String(), "[REDACTED]") {
		t.Fatalf("log output does not show redaction marker: %s", output.String())
	}
	if !strings.Contains(output.String(), "healthy") || !strings.Contains(output.String(), "api_token") {
		t.Fatalf("safe structured attributes were not preserved: %s", output.String())
	}
}

func TestHandlerRedactsAttributesAddedWithAttrs(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(NewHandler(slog.NewJSONHandler(&output, nil), nil)).
		With("refresh_token", "refresh-value")
	logger.Warn("session rotated")
	if strings.Contains(output.String(), "refresh-value") {
		t.Fatalf("WithAttrs leaked a secret: %s", output.String())
	}
}

func TestHandlerCanBeCalledConcurrently(t *testing.T) {
	buffer := NewBuffer()
	logger := slog.New(NewHandler(slog.NewJSONHandler(io.Discard, nil), buffer))
	done := make(chan struct{})
	for i := 0; i < 10; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 100; j++ {
				logger.Log(context.Background(), slog.LevelInfo, "heartbeat", "password", "redact-me")
			}
		}()
	}
	for i := 0; i < 10; i++ {
		<-done
	}
	if count := buffer.TakeDropped(); count == 0 {
		t.Fatal("expected bounded queue to report dropped entries")
	}
}

func TestBufferDiscardsTimestampsOutsideServerAcceptanceWindow(t *testing.T) {
	buffer := NewBuffer()
	now := time.Now().UTC()
	for _, timestamp := range []time.Time{now.Add(-MaxLogAge - time.Second), now.Add(MaxFutureSkew + time.Second)} {
		buffer.Add(Entry{Timestamp: timestamp, Level: "INFO", Message: "stale"})
	}
	buffer.Add(Entry{Timestamp: now, Level: "INFO", Message: "current"})
	buffer.DiscardInvalidTimestamps(now)
	batch := buffer.Batch()
	if len(batch) != 1 || batch[0].Message != "current" {
		t.Fatalf("remaining valid entries = %#v, want only current entry", batch)
	}
	if dropped := buffer.TakeDropped(); dropped != 2 {
		t.Fatalf("discarded timestamp count = %d, want 2", dropped)
	}
}
