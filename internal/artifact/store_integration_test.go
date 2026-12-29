package artifact

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestS3StorePutDeleteIntegration(t *testing.T) {
	endpoint := os.Getenv("TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("set TEST_S3_ENDPOINT to run S3-compatible storage integration tests")
	}
	t.Setenv("S3_ENDPOINT", endpoint)
	t.Setenv("S3_ACCESS_KEY", os.Getenv("TEST_S3_ACCESS_KEY"))
	t.Setenv("S3_SECRET_KEY", os.Getenv("TEST_S3_SECRET_KEY"))
	t.Setenv("S3_ARTIFACTS_BUCKET", os.Getenv("TEST_S3_ARTIFACTS_BUCKET"))
	t.Setenv("S3_USE_SSL", os.Getenv("TEST_S3_USE_SSL"))
	store, err := NewS3StoreFromEnv()
	if err != nil {
		t.Fatalf("configure test object store: %v", err)
	}
	if store == nil {
		t.Fatal("configured object store is nil")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	key := "integration-tests/" + uuid.NewString() + ".zip"
	body := []byte("integration-test-object")
	if err := store.Put(ctx, key, bytes.NewReader(body), int64(len(body))); err != nil {
		t.Fatalf("put test object: %v", err)
	}
	if err := store.Delete(ctx, key); err != nil {
		t.Fatalf("delete test object: %v", err)
	}
}
