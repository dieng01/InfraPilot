package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/infrapilot/infrapilot/internal/logredact"
)

const (
	MaxLogBatchEntries = 50
	MaxLogBatchBytes   = 128 * 1024
	MaxLogMessageBytes = 4 * 1024
	LogBufferCapacity  = 500
	MaxLogAge          = 7 * 24 * time.Hour
	MaxFutureSkew      = 5 * time.Minute
)

type Entry struct {
	Timestamp   time.Time `json:"timestamp"`
	Level       string    `json:"level"`
	Source      string    `json:"source"`
	Message     string    `json:"message"`
	ContainerID string    `json:"container_id,omitempty"`
}

type Buffer struct {
	mu      sync.Mutex
	entries []Entry
	dropped uint64
}

func NewBuffer() *Buffer {
	return &Buffer{entries: make([]Entry, 0, LogBufferCapacity)}
}

func (b *Buffer) Add(entry Entry) bool {
	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now().UTC()
	}
	entry.Timestamp = entry.Timestamp.UTC()
	entry.Level = normalizeLevel(entry.Level)
	entry.Source = "agent"
	entry.Message = truncateUTF8(logredact.String(entry.Message), MaxLogMessageBytes)

	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.entries) >= LogBufferCapacity {
		b.dropped++
		return false
	}
	b.entries = append(b.entries, entry)
	return true
}

func (b *Buffer) Batch() []Entry {
	b.mu.Lock()
	defer b.mu.Unlock()

	batch := make([]Entry, 0, min(MaxLogBatchEntries, len(b.entries)))
	for _, entry := range b.entries {
		if len(batch) >= MaxLogBatchEntries {
			break
		}
		candidate := append(batch, entry)
		encoded, err := jsonSize(candidate)
		if err != nil || encoded > MaxLogBatchBytes {
			break
		}
		batch = candidate
	}
	return batch
}

func (b *Buffer) Ack(count int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if count <= 0 {
		return
	}
	if count >= len(b.entries) {
		b.entries = b.entries[:0]
		return
	}
	copy(b.entries, b.entries[count:])
	b.entries = b.entries[:len(b.entries)-count]
}

func (b *Buffer) DiscardInvalidTimestamps(now time.Time) {
	cutoff := now.Add(-MaxLogAge)
	futureLimit := now.Add(MaxFutureSkew)
	b.mu.Lock()
	defer b.mu.Unlock()
	kept := b.entries[:0]
	for _, entry := range b.entries {
		if entry.Timestamp.Before(cutoff) || entry.Timestamp.After(futureLimit) {
			b.dropped++
			continue
		}
		kept = append(kept, entry)
	}
	b.entries = kept
}

func (b *Buffer) TakeDropped() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	dropped := b.dropped
	b.dropped = 0
	return dropped
}

type Handler struct {
	inner  slog.Handler
	buffer *Buffer
	source string
}

func NewHandler(inner slog.Handler, buffer *Buffer) *Handler {
	return &Handler{inner: inner, buffer: buffer, source: "agent"}
}

func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *Handler) Handle(ctx context.Context, record slog.Record) error {
	message := truncateUTF8(logredact.String(record.Message), MaxLogMessageBytes)
	level := normalizeLevel(record.Level.String())
	if h.buffer != nil {
		h.buffer.Add(Entry{Timestamp: record.Time, Level: level, Source: h.source, Message: message})
	}
	clean := slog.NewRecord(record.Time, record.Level, message, record.PC)
	var safeAttributes []slog.Attr
	record.Attrs(func(attribute slog.Attr) bool {
		safeAttributes = append(safeAttributes, sanitizeAttr(attribute))
		return true
	})
	clean.AddAttrs(safeAttributes...)
	return h.inner.Handle(ctx, clean)
}

func (h *Handler) WithAttrs(attributes []slog.Attr) slog.Handler {
	safe := make([]slog.Attr, len(attributes))
	for index, attribute := range attributes {
		safe[index] = sanitizeAttr(attribute)
	}
	return &Handler{inner: h.inner.WithAttrs(safe), buffer: h.buffer, source: h.source}
}

func (h *Handler) WithGroup(name string) slog.Handler {
	return &Handler{inner: h.inner.WithGroup(name), buffer: h.buffer, source: h.source}
}

func sanitizeAttr(attribute slog.Attr) slog.Attr {
	if logredact.SensitiveKey(attribute.Key) {
		return slog.String(attribute.Key, logredact.Redacted)
	}
	value := attribute.Value.Resolve()
	switch value.Kind() {
	case slog.KindString:
		return slog.String(attribute.Key, logredact.String(value.String()))
	case slog.KindGroup:
		group := value.Group()
		for index := range group {
			group[index] = sanitizeAttr(group[index])
		}
		return slog.Attr{Key: attribute.Key, Value: slog.GroupValue(group...)}
	case slog.KindAny:
		return slog.Any(attribute.Key, logredact.JSONValue(value.Any()))
	default:
		return slog.Attr{Key: attribute.Key, Value: value}
	}
}

func normalizeLevel(level string) string {
	switch level {
	case "DEBUG", "INFO", "WARN", "ERROR":
		return level
	default:
		return "INFO"
	}
}

func truncateUTF8(value string, maxBytes int) string {
	if len(value) <= maxBytes {
		return value
	}
	value = value[:maxBytes]
	for len(value) > 0 && !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}

func jsonSize(entries []Entry) (int, error) {
	encoded, err := json.Marshal(struct {
		Entries []Entry `json:"entries"`
	}{Entries: entries})
	if err != nil {
		return 0, fmt.Errorf("encode log batch: %w", err)
	}
	return len(encoded), nil
}
