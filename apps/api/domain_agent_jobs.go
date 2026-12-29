package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func completeCaddyDomainJob(ctx context.Context, tx pgx.Tx, jobID uuid.UUID, jobType string, payload []byte, status string, result json.RawMessage, errorMessage string) error {
	var input struct {
		RouteID string `json:"route_id"`
	}
	if err := json.Unmarshal(payload, &input); err != nil {
		return errors.New("invalid domain job payload")
	}
	routeID, err := uuid.Parse(input.RouteID)
	if err != nil {
		return errors.New("invalid domain route ID")
	}
	if status == "failed" {
		message := strings.TrimSpace(errorMessage)
		if len(message) > 4096 {
			message = message[:4096]
		}
		command, err := tx.Exec(ctx, `UPDATE application_domains
			SET status='failed',error_message=$2,updated_at=NOW()
			WHERE id=$1 AND agent_job_id=$3 AND status IN ('provisioning','removing')`,
			routeID, message, jobID)
		if err != nil {
			return err
		}
		if command.RowsAffected() != 1 {
			return errors.New("domain is no longer awaiting this Agent result")
		}
		return nil
	}
	var response struct {
		RouteID string `json:"route_id"`
		Status  string `json:"status"`
	}
	if err := json.Unmarshal(result, &response); err != nil || response.RouteID != routeID.String() {
		return errors.New("Caddy route result does not match the requested domain")
	}
	if jobType == "caddy.domain.apply" {
		if response.Status != "active" {
			return errors.New("Caddy route was not activated")
		}
		command, err := tx.Exec(ctx, `UPDATE application_domains
			SET status='active',error_message=NULL,updated_at=NOW()
			WHERE id=$1 AND agent_job_id=$2 AND status='provisioning'`, routeID, jobID)
		if err != nil {
			return err
		}
		if command.RowsAffected() != 1 {
			return errors.New("domain is no longer awaiting this Agent result")
		}
		return nil
	}
	if response.Status != "removed" {
		return errors.New("Caddy route was not removed")
	}
	command, err := tx.Exec(ctx, `DELETE FROM application_domains
		WHERE id=$1 AND agent_job_id=$2 AND status='removing'`, routeID, jobID)
	if err != nil {
		return err
	}
	if command.RowsAffected() != 1 {
		return errors.New("domain is no longer awaiting this Agent result")
	}
	return nil
}

func failCaddyDomainJob(ctx context.Context, tx pgx.Tx, jobID uuid.UUID, message string) error {
	if len(message) > 4096 {
		message = message[:4096]
	}
	_, err := tx.Exec(ctx, `UPDATE application_domains SET status='failed',error_message=$2,updated_at=NOW()
		WHERE agent_job_id=$1 AND status IN ('provisioning','removing')`, jobID, message)
	return err
}
