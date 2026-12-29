package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	infrapilot_artifact "github.com/infrapilot/infrapilot/internal/artifact"
	infrapilot_auth "github.com/infrapilot/infrapilot/internal/auth"
)

func TestApplicationZipArtifactLifecycleIntegration(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set TEST_DATABASE_URL to run ZIP artifact integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatalf("create integration database pool: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Ping(ctx); err != nil {
		t.Fatalf("connect to integration database: %v", err)
	}
	orgID, foreignOrgID, userID, applicationID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	slug := "artifact-api-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	foreignSlug := "artifact-other-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	email := "artifact-" + uuid.NewString() + "@example.test"
	if _, err := db.Exec(ctx, `INSERT INTO organizations(id,name,slug) VALUES
		($1,'Artifact Test',$2),($3,'Foreign Artifact Test',$4)`, orgID, slug, foreignOrgID, foreignSlug); err != nil {
		t.Fatalf("create organizations: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO users(id,email) VALUES($1,$2)`, userID, email); err != nil {
		t.Fatalf("create test user: %v", err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO applications(id,organization_id,name,app_type)
		VALUES($1,$2,'artifact-test','docker')`, applicationID, orgID); err != nil {
		t.Fatalf("create application: %v", err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(context.Background(), `DELETE FROM organizations WHERE id IN ($1,$2)`, orgID, foreignOrgID); err != nil {
			t.Errorf("delete artifact test organizations: %v", err)
		}
		if _, err := db.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, userID); err != nil {
			t.Errorf("delete artifact test user: %v", err)
		}
	})
	redisClient := redis.NewClient(&redis.Options{
		Addr: "127.0.0.1:1", DialTimeout: 100 * time.Millisecond,
		ReadTimeout: 100 * time.Millisecond, WriteTimeout: 100 * time.Millisecond,
	})
	defer redisClient.Close()
	store := &memoryArtifactStore{objects: make(map[string][]byte)}
	api := &API{db: db, redis: redisClient, artifactStore: store}
	claims := &infrapilot_auth.Claims{
		OrgID: orgID.String(), UserID: userID.String(),
		Permissions: []string{"deployment.create", "deployment.read"},
	}
	archive := testArtifactZip(t, "src/main.go", "package main\n")
	upload := func(data []byte, key string, identity *infrapilot_auth.Claims) *httptest.ResponseRecorder {
		t.Helper()
		body, contentType := multipartArtifactBody(t, "source.zip", "application/zip", data)
		request := httptest.NewRequest(http.MethodPost, "/api/v1/applications/"+applicationID.String()+"/artifacts", body)
		request.Header.Set("Content-Type", contentType)
		request.Header.Set("Idempotency-Key", key)
		request = request.WithContext(context.WithValue(request.Context(), claimsContextKey{}, identity))
		response := httptest.NewRecorder()
		api.applicationArtifacts(response, request, applicationID)
		return response
	}
	created := upload(archive, "artifact-integration-upload", claims)
	if created.Code != http.StatusCreated {
		t.Fatalf("upload status=%d body=%s", created.Code, created.Body.String())
	}
	var response struct {
		ID       uuid.UUID `json:"id"`
		FileName string    `json:"filename"`
		Checksum string    `json:"checksum_sha256"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.ID == uuid.Nil || response.FileName != "source.zip" || len(response.Checksum) != 64 {
		t.Fatalf("uploaded artifact response = %#v", response)
	}
	var objectKey, checksum string
	var objectSize, expandedSize int64
	var fileCount int
	if err := db.QueryRow(ctx, `SELECT object_key,trim(checksum_sha256),size_bytes,expanded_size_bytes,file_count
		FROM application_artifacts WHERE id=$1 AND organization_id=$2`, response.ID, orgID).
		Scan(&objectKey, &checksum, &objectSize, &expandedSize, &fileCount); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(objectKey, "artifacts/"+orgID.String()+"/"+applicationID.String()+"/") ||
		checksum != response.Checksum || objectSize != int64(len(archive)) ||
		expandedSize != int64(len("package main\n")) || fileCount != 1 {
		t.Fatalf("stored artifact metadata key=%q checksum=%q size=%d expanded=%d files=%d",
			objectKey, checksum, objectSize, expandedSize, fileCount)
	}
	stored, ok := store.get(objectKey)
	if !ok || !bytes.Equal(stored, archive) {
		t.Fatal("validated ZIP bytes were not persisted to the private object store")
	}

	replay := upload(archive, "artifact-integration-upload", claims)
	if replay.Code != http.StatusOK || len(store.keys()) != 1 {
		t.Fatalf("idempotent upload status=%d objects=%d body=%s", replay.Code, len(store.keys()), replay.Body.String())
	}
	conflict := upload(testArtifactZip(t, "src/main.go", "different content"), "artifact-integration-upload", claims)
	if conflict.Code != http.StatusConflict || len(store.keys()) != 1 {
		t.Fatalf("idempotency conflict status=%d objects=%d body=%s", conflict.Code, len(store.keys()), conflict.Body.String())
	}
	for index := 0; index < 21; index++ {
		if _, err := db.Exec(ctx, `INSERT INTO application_artifacts
			(application_id,organization_id,uploaded_by,original_filename,object_key,content_type,
			 size_bytes,expanded_size_bytes,file_count,checksum_sha256)
			VALUES($1,$2,$3,$4,$5,'application/zip',52428800,0,1,$6)`,
			applicationID, orgID, userID, fmt.Sprintf("quota-%d.zip", index),
			fmt.Sprintf("test-quota/%d", index), strings.Repeat("a", 64)); err != nil {
			t.Fatalf("create artifact quota fixture %d: %v", index, err)
		}
	}
	overQuota := upload(archive, "artifact-over-quota", claims)
	if overQuota.Code != http.StatusConflict || len(store.keys()) != 1 {
		t.Fatalf("over-quota upload status=%d objects=%d body=%s", overQuota.Code, len(store.keys()), overQuota.Body.String())
	}

	foreignClaims := &infrapilot_auth.Claims{
		OrgID: foreignOrgID.String(), UserID: userID.String(), Permissions: []string{"deployment.read"},
	}
	foreignRequest := httptest.NewRequest(http.MethodGet, "/api/v1/applications/"+applicationID.String()+"/artifacts", nil)
	foreignRequest = foreignRequest.WithContext(context.WithValue(foreignRequest.Context(), claimsContextKey{}, foreignClaims))
	foreignResponse := httptest.NewRecorder()
	api.applicationArtifacts(foreignResponse, foreignRequest, applicationID)
	if foreignResponse.Code != http.StatusNotFound {
		t.Fatalf("cross-organization artifact list status=%d body=%s", foreignResponse.Code, foreignResponse.Body.String())
	}

	listRequest := httptest.NewRequest(http.MethodGet, "/api/v1/applications/"+applicationID.String()+"/artifacts", nil)
	listRequest = listRequest.WithContext(context.WithValue(listRequest.Context(), claimsContextKey{}, claims))
	listResponse := httptest.NewRecorder()
	api.applicationArtifacts(listResponse, listRequest, applicationID)
	if listResponse.Code != http.StatusOK || !strings.Contains(listResponse.Body.String(), "source.zip") {
		t.Fatalf("artifact list status=%d body=%s", listResponse.Code, listResponse.Body.String())
	}

	deleteRequest := httptest.NewRequest(http.MethodDelete, "/api/v1/applications/"+applicationID.String()+"/artifacts/"+response.ID.String(), nil)
	deleteRequest = deleteRequest.WithContext(context.WithValue(deleteRequest.Context(), claimsContextKey{}, claims))
	deleteResponse := httptest.NewRecorder()
	api.applicationArtifactRoute(deleteResponse, deleteRequest, applicationID, response.ID)
	if deleteResponse.Code != http.StatusNoContent {
		t.Fatalf("artifact delete status=%d body=%s", deleteResponse.Code, deleteResponse.Body.String())
	}
	if _, exists := store.get(objectKey); exists {
		t.Fatal("artifact object remains after deletion")
	}
	var remaining int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM application_artifacts WHERE id=$1`, response.ID).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("artifact metadata rows after deletion = %d", remaining)
	}

	invalid := upload([]byte("not a ZIP"), "invalid-upload", claims)
	if invalid.Code != http.StatusBadRequest || len(store.keys()) != 0 {
		t.Fatalf("invalid ZIP upload status=%d objects=%d body=%s", invalid.Code, len(store.keys()), invalid.Body.String())
	}
}

type memoryArtifactStore struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func (s *memoryArtifactStore) Put(_ context.Context, key string, source io.Reader, size int64) error {
	data, err := io.ReadAll(io.LimitReader(source, size+1))
	if err != nil {
		return err
	}
	if int64(len(data)) != size {
		return errors.New("object size mismatch")
	}
	s.mu.Lock()
	s.objects[key] = data
	s.mu.Unlock()
	return nil
}

func (s *memoryArtifactStore) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	delete(s.objects, key)
	s.mu.Unlock()
	return nil
}

func (s *memoryArtifactStore) get(key string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, ok := s.objects[key]
	return append([]byte(nil), data...), ok
}

func (s *memoryArtifactStore) keys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := make([]string, 0, len(s.objects))
	for key := range s.objects {
		keys = append(keys, key)
	}
	return keys
}

var _ infrapilot_artifact.Store = (*memoryArtifactStore)(nil)
