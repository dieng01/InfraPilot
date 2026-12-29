package collector

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/net"
)

type Metrics struct {
	CPUUsage    float64   `json:"cpu_usage"`
	MemoryUsed  int64     `json:"memory_used"`
	MemoryTotal int64     `json:"memory_total"`
	DiskUsed    int64     `json:"disk_used"`
	DiskTotal   int64     `json:"disk_total"`
	NetworkRX   int64     `json:"network_rx"`
	NetworkTX   int64     `json:"network_tx"`
	CollectedAt time.Time `json:"collected_at"`
}

type Inventory struct {
	Hostname     string `json:"hostname"`
	OS           string `json:"os_name"`
	OSVersion    string `json:"os_version"`
	Architecture string `json:"architecture"`
	AgentVersion string `json:"agent_version"`
}

func Collect(ctx context.Context, rootPath string) (Metrics, error) {
	cpuUsage, err := cpu.PercentWithContext(ctx, 200*time.Millisecond, false)
	if err != nil {
		return Metrics{}, err
	}
	memory, err := mem.VirtualMemoryWithContext(ctx)
	if err != nil {
		return Metrics{}, err
	}
	root, err := disk.UsageWithContext(ctx, rootPath)
	if err != nil {
		return Metrics{}, err
	}
	network, err := net.IOCountersWithContext(ctx, false)
	if err != nil {
		return Metrics{}, err
	}
	var cpuPercent float64
	if len(cpuUsage) > 0 {
		cpuPercent = cpuUsage[0]
	}
	var networkRX, networkTX uint64
	for _, nic := range network {
		if ^uint64(0)-networkRX < nic.BytesRecv || ^uint64(0)-networkTX < nic.BytesSent {
			return Metrics{}, errors.New("network counters exceed system integer range")
		}
		networkRX += nic.BytesRecv
		networkTX += nic.BytesSent
	}
	values := []uint64{memory.Used, memory.Total, root.Used, root.Total, networkRX, networkTX}
	for _, value := range values {
		if value > math.MaxInt64 {
			return Metrics{}, errors.New("system metric exceeds database integer range")
		}
	}
	if math.IsNaN(cpuPercent) || math.IsInf(cpuPercent, 0) || cpuPercent < 0 || cpuPercent > 100 {
		return Metrics{}, errors.New("system returned invalid CPU usage")
	}
	return Metrics{
		CPUUsage:    cpuPercent,
		MemoryUsed:  int64(memory.Used),
		MemoryTotal: int64(memory.Total),
		DiskUsed:    int64(root.Used),
		DiskTotal:   int64(root.Total),
		NetworkRX:   int64(networkRX),
		NetworkTX:   int64(networkTX),
		CollectedAt: time.Now().UTC(),
	}, nil
}

func CollectInventory(ctx context.Context, version string) (Inventory, error) {
	info, err := host.InfoWithContext(ctx)
	if err != nil {
		return Inventory{}, err
	}
	return Inventory{
		Hostname:     info.Hostname,
		OS:           info.Platform,
		OSVersion:    info.PlatformVersion,
		Architecture: info.KernelArch,
		AgentVersion: version,
	}, nil
}
