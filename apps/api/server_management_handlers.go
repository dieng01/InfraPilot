package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	agentfirewall "github.com/infrapilot/infrapilot/agent/firewall"
)

type serverMetric struct {
	CPUUsage    float64   `json:"cpu_usage"`
	MemoryUsed  int64     `json:"memory_used"`
	MemoryTotal int64     `json:"memory_total"`
	DiskUsed    int64     `json:"disk_used"`
	DiskTotal   int64     `json:"disk_total"`
	NetworkRX   int64     `json:"network_rx"`
	NetworkTX   int64     `json:"network_tx"`
	CollectedAt time.Time `json:"collected_at"`
}

func (a *API) serverMetrics(w http.ResponseWriter, r *http.Request, serverID uuid.UUID) {
	if !a.requirePermission(r, "server.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	limit, err := parseMetricsLimit(r.URL.Query().Get("limit"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT cpu_usage,memory_used,memory_total,disk_used,disk_total,network_rx,network_tx,collected_at
		FROM (
			SELECT COALESCE(cpu_usage,0) AS cpu_usage,COALESCE(memory_used,0) AS memory_used,
				COALESCE(memory_total,0) AS memory_total,COALESCE(disk_used,0) AS disk_used,
				COALESCE(disk_total,0) AS disk_total,COALESCE(network_rx,0) AS network_rx,
				COALESCE(network_tx,0) AS network_tx,collected_at
			FROM server_metrics WHERE server_id=$1 ORDER BY collected_at DESC LIMIT $2
		) recent ORDER BY collected_at ASC`, serverID, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not query server metrics"})
		return
	}
	defer rows.Close()
	metrics := make([]serverMetric, 0)
	for rows.Next() {
		var metric serverMetric
		if err := rows.Scan(
			&metric.CPUUsage, &metric.MemoryUsed, &metric.MemoryTotal,
			&metric.DiskUsed, &metric.DiskTotal, &metric.NetworkRX, &metric.NetworkTX,
			&metric.CollectedAt,
		); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read server metrics"})
			return
		}
		metrics = append(metrics, metric)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read server metrics"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": metrics})
}

func parseMetricsLimit(raw string) (int, error) {
	if raw == "" {
		return 120, nil
	}
	limit, err := strconv.Atoi(raw)
	if err != nil || limit < 1 || limit > 500 {
		return 0, errors.New("limit must be between 1 and 500")
	}
	return limit, nil
}

func (a *API) serverServiceInventory(w http.ResponseWriter, r *http.Request, serverID uuid.UUID) {
	if !a.requirePermission(r, "server.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT service_name,COALESCE(service_status,''),COALESCE(enabled,FALSE),updated_at
		FROM server_services WHERE server_id=$1 ORDER BY service_name`, serverID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not query server services"})
		return
	}
	defer rows.Close()
	services := make([]map[string]any, 0)
	for rows.Next() {
		var name, status string
		var enabled bool
		var updatedAt time.Time
		if err := rows.Scan(&name, &status, &enabled, &updatedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read server services"})
			return
		}
		services = append(services, map[string]any{
			"service_name": name, "service_status": status, "enabled": enabled, "updated_at": updatedAt,
		})
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read server services"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": services})
}

func (a *API) serverContainerInventory(w http.ResponseWriter, r *http.Request, serverID uuid.UUID) {
	if !a.requirePermission(r, "server.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT container_id,names,image,state,status,updated_at
		FROM server_containers WHERE server_id=$1 ORDER BY container_id`, serverID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not query server containers"})
		return
	}
	defer rows.Close()
	containers := make([]map[string]any, 0)
	for rows.Next() {
		var id, image, state, status string
		var names []byte
		var updatedAt time.Time
		if err := rows.Scan(&id, &names, &image, &state, &status, &updatedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read server containers"})
			return
		}
		containers = append(containers, map[string]any{
			"container_id": id, "names": json.RawMessage(names), "image": image,
			"state": state, "status": status, "updated_at": updatedAt,
		})
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read server containers"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": containers})
}

func (a *API) serverProcessInventory(w http.ResponseWriter, r *http.Request, serverID uuid.UUID) {
	if !a.requirePermission(r, "server.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	var truncated bool
	var collectedAt time.Time
	err := a.db.QueryRow(r.Context(), `SELECT truncated,collected_at
		FROM server_process_inventory WHERE server_id=$1`, serverID).Scan(&truncated, &collectedAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not query process inventory metadata"})
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT pid,name,status FROM server_processes
		WHERE server_id=$1 ORDER BY pid`, serverID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not query server processes"})
		return
	}
	defer rows.Close()
	processes := make([]map[string]any, 0)
	for rows.Next() {
		var pid int32
		var name, status string
		if err := rows.Scan(&pid, &name, &status); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read server processes"})
			return
		}
		processes = append(processes, map[string]any{"pid": pid, "name": name, "status": status})
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read server processes"})
		return
	}
	var collectedAtResponse any
	if !collectedAt.IsZero() {
		collectedAtResponse = collectedAt
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": processes, "truncated": truncated, "collected_at": collectedAtResponse})
}

func (a *API) serverPortInventory(w http.ResponseWriter, r *http.Request, serverID uuid.UUID) {
	if !a.requirePermission(r, "server.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	var truncated bool
	var collectedAt time.Time
	err := a.db.QueryRow(r.Context(), `SELECT truncated,collected_at
		FROM server_port_inventory WHERE server_id=$1`, serverID).Scan(&truncated, &collectedAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not query listening port inventory metadata"})
		return
	}
	rows, err := a.db.Query(r.Context(), `SELECT protocol,address,port,pid FROM server_listening_ports
		WHERE server_id=$1 ORDER BY protocol,address,port,pid`, serverID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not query listening ports"})
		return
	}
	defer rows.Close()
	ports := make([]map[string]any, 0)
	for rows.Next() {
		var protocol, address string
		var port, pid int32
		if err := rows.Scan(&protocol, &address, &port, &pid); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read listening ports"})
			return
		}
		ports = append(ports, map[string]any{
			"protocol": protocol, "address": address, "port": port, "pid": pid,
		})
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read listening ports"})
		return
	}
	var collectedAtResponse any
	if !collectedAt.IsZero() {
		collectedAtResponse = collectedAt
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": ports, "truncated": truncated, "collected_at": collectedAtResponse,
	})
}

func (a *API) serverFirewallInventory(w http.ResponseWriter, r *http.Request, serverID uuid.UUID) {
	if !a.requirePermission(r, "server.read") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	var encoded []byte
	err := a.db.QueryRow(r.Context(), `SELECT snapshot FROM server_firewall_inventory WHERE server_id=$1`, serverID).Scan(&encoded)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "unknown", "providers": []agentfirewall.Provider{}, "truncated": false, "collected_at": nil,
		})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not query firewall inventory"})
		return
	}
	var snapshot agentfirewall.Snapshot
	if err := json.Unmarshal(encoded, &snapshot); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "stored firewall inventory is invalid"})
		return
	}
	writeJSON(w, http.StatusOK, snapshot)
}
