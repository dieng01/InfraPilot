package process

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	gprocess "github.com/shirou/gopsutil/v4/process"
)

const maxProcesses = 500

type Process struct {
	PID    int32  `json:"pid"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

type Snapshot struct {
	Processes   []Process `json:"processes"`
	Truncated   bool      `json:"truncated"`
	CollectedAt time.Time `json:"collected_at"`
}

type Manager struct{}

func NewManager() *Manager {
	return &Manager{}
}

func (m *Manager) List(ctx context.Context) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	items, err := gprocess.ProcessesWithContext(ctx)
	if err != nil {
		return Snapshot{}, fmt.Errorf("list system processes: %w", err)
	}
	items, truncated := boundedProcesses(items)
	processes := make([]Process, 0, len(items))
	for _, item := range items {
		if item.Pid <= 0 {
			continue
		}
		name, err := item.NameWithContext(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return Snapshot{}, ctx.Err()
			}
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" || len(name) > 255 {
			continue
		}
		status := ""
		states, err := item.StatusWithContext(ctx)
		if err != nil && ctx.Err() != nil {
			return Snapshot{}, ctx.Err()
		}
		if len(states) > 0 {
			status = states[0]
		}
		processes = append(processes, Process{PID: item.Pid, Name: name, Status: status})
	}

	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	return Snapshot{
		Processes:   processes,
		Truncated:   truncated,
		CollectedAt: time.Now().UTC(),
	}, nil
}

func boundedProcesses(items []*gprocess.Process) ([]*gprocess.Process, bool) {
	sorted := append([]*gprocess.Process(nil), items...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Pid < sorted[j].Pid
	})
	truncated := len(sorted) > maxProcesses
	if truncated {
		sorted = sorted[:maxProcesses]
	}
	return sorted, truncated
}

var errInvalidProcessInventory = errors.New("invalid process inventory")

func ValidateSnapshot(snapshot Snapshot) error {
	if snapshot.Processes == nil || len(snapshot.Processes) > maxProcesses || snapshot.CollectedAt.IsZero() {
		return errInvalidProcessInventory
	}
	seen := make(map[int32]struct{}, len(snapshot.Processes))
	for _, item := range snapshot.Processes {
		if item.PID <= 0 || strings.TrimSpace(item.Name) == "" || len(item.Name) > 255 || len(item.Status) > 50 {
			return errInvalidProcessInventory
		}
		if _, exists := seen[item.PID]; exists {
			return errInvalidProcessInventory
		}
		seen[item.PID] = struct{}{}
	}
	return nil
}
