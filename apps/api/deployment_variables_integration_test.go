package main

import (
	"context"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infrapilot/infrapilot/internal/deploymentsecret"
)

func TestDeploymentVariablesIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run deployment variable integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create integration database pool: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Ping(ctx); err != nil {
		t.Fatalf("connect to integration database: %v", err)
	}

	orgID, serverID, appID, environmentID, jobID, deploymentID :=
		uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	slug := "deployment-vars-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES($1,'Deployment Variables Test',$2)`, orgID, slug); err != nil {
		t.Fatalf("create organization: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id=$1`, orgID); err != nil {
			t.Errorf("delete integration organization: %v", err)
		}
	})
	if _, err := db.Exec(ctx, `INSERT INTO servers(id,organization_id,name,status,last_seen_at) VALUES($1,$2,'deployment-vars','online',NOW())`, serverID, orgID); err != nil {
		t.Fatalf("create server: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO applications(id,organization_id,name,app_type) VALUES($1,$2,'deployment-vars','docker')`, appID, orgID); err != nil {
		t.Fatalf("create application: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO environments(id,application_id,name,environment_type,server_id)
		VALUES($1,$2,'production','production',$3)`, environmentID, appID, serverID); err != nil {
		t.Fatalf("create environment: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO jobs(id,organization_id,server_id,type,payload,status,retry_safe,execution_target)
		VALUES($1,$2,$3,'docker.image.deploy','{}','leased',TRUE,'agent')`, jobID, orgID, serverID); err != nil {
		t.Fatalf("create Agent job: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO deployments
		(id,application_id,environment_id,image_ref,container_port,status,started_at,agent_job_id)
		VALUES($1,$2,$3,'docker.io/library/nginx:stable',80,'deploying',NOW(),$4)`,
		deploymentID, appID, environmentID, jobID); err != nil {
		t.Fatalf("create deployment: %v", err)
	}

	box, err := deploymentsecret.NewFromBase64(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	plaintext := "top-secret-value"
	ciphertext, err := box.Encrypt(plaintext, environmentVariableAAD(orgID.String(), appID.String(), environmentID.String(), "API_TOKEN"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO environment_variables(environment_id,name,encrypted_value)
		VALUES($1,'API_TOKEN',$2)`, environmentID, ciphertext); err != nil {
		t.Fatalf("create encrypted environment variable: %v", err)
	}
	var persisted string
	if err := db.QueryRow(ctx, `SELECT encrypted_value FROM environment_variables WHERE environment_id=$1 AND name='API_TOKEN'`, environmentID).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(persisted, plaintext) {
		t.Fatal("environment variable was persisted in plaintext")
	}

	api := &API{db: db, deploymentSecrets: box}
	got, err := api.decryptDeploymentVariables(ctx, deploymentID, jobID, serverID)
	if err != nil {
		t.Fatalf("decrypt variables for assigned Agent: %v", err)
	}
	if got["API_TOKEN"] != plaintext || len(got) != 1 {
		t.Fatalf("decrypted variables = %#v", got)
	}
	if _, err := api.decryptDeploymentVariables(ctx, deploymentID, uuid.New(), serverID); err == nil {
		t.Fatal("variables were exposed to an unrelated Agent job")
	}
}
