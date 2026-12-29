package process

import (
	"testing"
	"time"

	gprocess "github.com/shirou/gopsutil/v4/process"
)

func TestBoundedProcessesSortsAndLimitsInventory(t *testing.T) {
	items := make([]*gprocess.Process, maxProcesses+1)
	for index := range items {
		items[index] = &gprocess.Process{Pid: int32(maxProcesses + 1 - index)}
	}

	got, truncated := boundedProcesses(items)
	if !truncated {
		t.Fatal("expected inventory to report truncation")
	}
	if len(got) != maxProcesses {
		t.Fatalf("process count = %d, want %d", len(got), maxProcesses)
	}
	if got[0].Pid != 1 || got[len(got)-1].Pid != maxProcesses {
		t.Fatalf("bounded process range = %d..%d, want 1..%d", got[0].Pid, got[len(got)-1].Pid, maxProcesses)
	}
}

func TestBoundedProcessesDoesNotTruncateSmallInventory(t *testing.T) {
	items := []*gprocess.Process{{Pid: 2}, {Pid: 1}}

	got, truncated := boundedProcesses(items)
	if truncated {
		t.Fatal("unexpected truncation")
	}
	if len(got) != 2 || got[0].Pid != 1 || got[1].Pid != 2 {
		t.Fatalf("sorted processes = %#v", got)
	}
}

func TestValidateSnapshotAcceptsEmptyInventory(t *testing.T) {
	snapshot := Snapshot{Processes: make([]Process, 0), CollectedAt: time.Now().UTC()}
	if err := ValidateSnapshot(snapshot); err != nil {
		t.Fatalf("empty snapshot is invalid: %v", err)
	}
}

func TestLargeProcessSnapshotIsBoundedAndValid(t *testing.T) {
	items := make([]*gprocess.Process, maxProcesses+1)
	for index := range items {
		items[index] = &gprocess.Process{Pid: int32(index + 1)}
	}
	bounded, truncated := boundedProcesses(items)
	snapshot := Snapshot{Truncated: truncated, CollectedAt: time.Now().UTC()}
	snapshot.Processes = make([]Process, len(bounded))
	for index, item := range bounded {
		snapshot.Processes[index] = Process{PID: item.Pid, Name: "process"}
	}
	if !snapshot.Truncated || len(snapshot.Processes) != maxProcesses {
		t.Fatalf("snapshot count=%d truncated=%t", len(snapshot.Processes), snapshot.Truncated)
	}
	if err := ValidateSnapshot(snapshot); err != nil {
		t.Fatalf("bounded snapshot is invalid: %v", err)
	}
}

func TestValidateSnapshotRejectsInvalidOrDuplicateProcesses(t *testing.T) {
	collectedAt := time.Now().UTC()
	tests := []struct {
		name     string
		snapshot Snapshot
		wantErr  bool
	}{
		{
			name: "valid",
			snapshot: Snapshot{
				Processes:   []Process{{PID: 1, Name: "init", Status: "S"}},
				CollectedAt: collectedAt,
			},
		},
		{
			name: "duplicate pid",
			snapshot: Snapshot{
				Processes:   []Process{{PID: 1, Name: "init"}, {PID: 1, Name: "other"}},
				CollectedAt: collectedAt,
			},
			wantErr: true,
		},
		{
			name: "invalid pid",
			snapshot: Snapshot{
				Processes:   []Process{{PID: 0, Name: "init"}},
				CollectedAt: collectedAt,
			},
			wantErr: true,
		},
		{name: "missing collection timestamp", snapshot: Snapshot{Processes: []Process{}}, wantErr: true},
		{name: "missing processes array", snapshot: Snapshot{CollectedAt: collectedAt}, wantErr: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateSnapshot(test.snapshot)
			if (err != nil) != test.wantErr {
				t.Fatalf("ValidateSnapshot() error = %v, wantErr %t", err, test.wantErr)
			}
		})
	}
}
