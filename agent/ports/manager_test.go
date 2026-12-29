package ports

import (
	"testing"
	"time"

	gnet "github.com/shirou/gopsutil/v4/net"
	"syscall"
)

func TestSnapshotPortsKeepsOnlyListeningTCPAndBoundUDP(t *testing.T) {
	snapshot, err := snapshotFromConnections([]gnet.ConnectionStat{
		{Type: uint32(syscall.SOCK_STREAM), Status: "LISTEN", Laddr: gnet.Addr{IP: "0.0.0.0", Port: 22}, Pid: 10},
		{Type: uint32(syscall.SOCK_STREAM), Status: "ESTABLISHED", Laddr: gnet.Addr{IP: "127.0.0.1", Port: 443}, Pid: 11},
		{Type: uint32(syscall.SOCK_DGRAM), Laddr: gnet.Addr{IP: "::", Port: 53}, Pid: 12},
		{Type: uint32(syscall.SOCK_DGRAM), Laddr: gnet.Addr{IP: "127.0.0.1", Port: 5353}, Raddr: gnet.Addr{IP: "127.0.0.1", Port: 5354}, Pid: 13},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Ports) != 2 {
		t.Fatalf("listening ports = %#v, want TCP and UDP listeners only", snapshot.Ports)
	}
	if snapshot.Ports[0].Protocol != "tcp" || snapshot.Ports[0].Port != 22 {
		t.Fatalf("first port = %#v, want TCP/22", snapshot.Ports[0])
	}
	if snapshot.Ports[1].Protocol != "udp" || snapshot.Ports[1].Port != 53 {
		t.Fatalf("second port = %#v, want UDP/53", snapshot.Ports[1])
	}
}

func TestSnapshotPortsAcceptsEmptyInventory(t *testing.T) {
	snapshot, err := snapshotFromConnections(nil)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Ports == nil || len(snapshot.Ports) != 0 {
		t.Fatalf("empty snapshot ports = %#v, want an empty array", snapshot.Ports)
	}
	if err := ValidateSnapshot(snapshot); err != nil {
		t.Fatalf("empty snapshot is invalid: %v", err)
	}
}

func TestSnapshotPortsBoundsLargeInventory(t *testing.T) {
	connections := make([]gnet.ConnectionStat, maxListeningPorts+1)
	for index := range connections {
		connections[index] = gnet.ConnectionStat{
			Type: uint32(syscall.SOCK_STREAM), Status: "LISTEN",
			Laddr: gnet.Addr{IP: "0.0.0.0", Port: uint32(index + 1)},
		}
	}
	snapshot, err := snapshotFromConnections(connections)
	if err != nil {
		t.Fatal(err)
	}
	if !snapshot.Truncated || len(snapshot.Ports) != maxListeningPorts {
		t.Fatalf("large snapshot count=%d truncated=%t", len(snapshot.Ports), snapshot.Truncated)
	}
	if err := ValidateSnapshot(snapshot); err != nil {
		t.Fatalf("large bounded snapshot is invalid: %v", err)
	}
}

func TestBoundedPortsSortsDeduplicatesAndReportsTruncation(t *testing.T) {
	ports := make([]Port, maxListeningPorts+1)
	for index := range ports {
		ports[index] = Port{Protocol: "tcp", Address: "0.0.0.0", Port: uint16(index + 1)}
	}
	ports = append(ports, ports[0])

	got, truncated := boundedPorts(ports)
	if !truncated {
		t.Fatal("expected inventory truncation")
	}
	if len(got) != maxListeningPorts {
		t.Fatalf("port count = %d, want %d", len(got), maxListeningPorts)
	}
	if got[0].Port != 1 || got[len(got)-1].Port != maxListeningPorts {
		t.Fatalf("bounded port range = %d..%d", got[0].Port, got[len(got)-1].Port)
	}
}

func TestValidateSnapshotRejectsInvalidPortRows(t *testing.T) {
	validTime := time.Now().UTC()
	tests := []struct {
		name     string
		snapshot Snapshot
		wantErr  bool
	}{
		{name: "valid", snapshot: Snapshot{Ports: []Port{{Protocol: "tcp", Address: "127.0.0.1", Port: 443}}, CollectedAt: validTime}},
		{name: "invalid protocol", snapshot: Snapshot{Ports: []Port{{Protocol: "icmp", Address: "127.0.0.1", Port: 443}}, CollectedAt: validTime}, wantErr: true},
		{name: "zero port", snapshot: Snapshot{Ports: []Port{{Protocol: "tcp", Address: "127.0.0.1"}}, CollectedAt: validTime}, wantErr: true},
		{name: "duplicate listener", snapshot: Snapshot{Ports: []Port{{Protocol: "tcp", Address: "127.0.0.1", Port: 443}, {Protocol: "tcp", Address: "127.0.0.1", Port: 443}}, CollectedAt: validTime}, wantErr: true},
		{name: "missing timestamp", snapshot: Snapshot{Ports: []Port{}}, wantErr: true},
		{name: "missing ports array", snapshot: Snapshot{CollectedAt: validTime}, wantErr: true},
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
