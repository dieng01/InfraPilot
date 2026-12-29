package ports

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"syscall"
	"time"

	gnet "github.com/shirou/gopsutil/v4/net"
)

const maxListeningPorts = 1000

type Port struct {
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     uint16 `json:"port"`
	PID      int32  `json:"pid"`
}

type Snapshot struct {
	Ports       []Port    `json:"ports"`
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

	connections, err := gnet.ConnectionsWithContext(ctx, "inet")
	if err != nil {
		return Snapshot{}, fmt.Errorf("list listening network ports: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}

	return snapshotFromConnections(connections)
}

func snapshotFromConnections(connections []gnet.ConnectionStat) (Snapshot, error) {
	listeners := make([]Port, 0)
	for _, connection := range connections {
		protocol := ""
		switch connection.Type {
		case uint32(syscall.SOCK_STREAM):
			if connection.Status != "LISTEN" {
				continue
			}
			protocol = "tcp"
		case uint32(syscall.SOCK_DGRAM):
			if connection.Raddr.Port != 0 {
				continue
			}
			protocol = "udp"
		default:
			continue
		}
		if connection.Laddr.Port == 0 || connection.Laddr.Port > 65535 {
			continue
		}

		address := strings.TrimSpace(connection.Laddr.IP)
		if address == "" {
			address = "*"
		}
		if len(address) > 64 || strings.ContainsAny(address, "\r\n\t") {
			continue
		}
		pid := connection.Pid
		if pid < 0 {
			pid = 0
		}
		listeners = append(listeners, Port{
			Protocol: protocol,
			Address:  address,
			Port:     uint16(connection.Laddr.Port),
			PID:      pid,
		})
	}

	listeners, truncated := boundedPorts(listeners)
	snapshot := Snapshot{
		Ports:       listeners,
		Truncated:   truncated,
		CollectedAt: time.Now().UTC(),
	}
	if err := ValidateSnapshot(snapshot); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}

func boundedPorts(ports []Port) ([]Port, bool) {
	sorted := append(make([]Port, 0, len(ports)), ports...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Protocol != sorted[j].Protocol {
			return sorted[i].Protocol < sorted[j].Protocol
		}
		if sorted[i].Address != sorted[j].Address {
			return sorted[i].Address < sorted[j].Address
		}
		if sorted[i].Port != sorted[j].Port {
			return sorted[i].Port < sorted[j].Port
		}
		return sorted[i].PID < sorted[j].PID
	})
	unique := sorted[:0]
	for _, item := range sorted {
		if len(unique) > 0 && unique[len(unique)-1] == item {
			continue
		}
		unique = append(unique, item)
	}
	truncated := len(unique) > maxListeningPorts
	if truncated {
		unique = unique[:maxListeningPorts]
	}
	return unique, truncated
}

var errInvalidPortInventory = errors.New("invalid listening port inventory")

func ValidateSnapshot(snapshot Snapshot) error {
	if snapshot.Ports == nil || len(snapshot.Ports) > maxListeningPorts || snapshot.CollectedAt.IsZero() {
		return errInvalidPortInventory
	}
	seen := make(map[Port]struct{}, len(snapshot.Ports))
	for _, item := range snapshot.Ports {
		if (item.Protocol != "tcp" && item.Protocol != "udp") ||
			strings.TrimSpace(item.Address) == "" || len(item.Address) > 64 ||
			strings.ContainsAny(item.Address, "\r\n\t") || item.Port == 0 || item.PID < 0 {
			return errInvalidPortInventory
		}
		if _, exists := seen[item]; exists {
			return errInvalidPortInventory
		}
		seen[item] = struct{}{}
	}
	return nil
}
