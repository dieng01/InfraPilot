package artifact

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

type Store interface {
	Put(context.Context, string, io.Reader, int64) error
	Delete(context.Context, string) error
}

type S3Store struct {
	client *minio.Client
	bucket string
}

func NewS3StoreFromEnv() (Store, error) {
	endpoint := strings.TrimSpace(os.Getenv("S3_ENDPOINT"))
	accessKey := os.Getenv("S3_ACCESS_KEY")
	secretKey := os.Getenv("S3_SECRET_KEY")
	if endpoint == "" && accessKey == "" && secretKey == "" {
		return nil, nil
	}
	if endpoint == "" || accessKey == "" || secretKey == "" {
		return nil, errors.New("S3_ENDPOINT, S3_ACCESS_KEY, and S3_SECRET_KEY must be configured together")
	}
	secure, err := strconv.ParseBool(envOrDefault("S3_USE_SSL", "false"))
	if err != nil {
		return nil, fmt.Errorf("parse S3_USE_SSL: %w", err)
	}
	client, err := minio.New(endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(accessKey, secretKey, ""),
		Secure: secure,
	})
	if err != nil {
		return nil, fmt.Errorf("configure artifact object storage: %w", err)
	}
	return &S3Store{
		client: client,
		bucket: envOrDefault("S3_ARTIFACTS_BUCKET", "infrapilot-artifacts"),
	}, nil
}

func (s *S3Store) Put(ctx context.Context, objectKey string, source io.Reader, size int64) error {
	if err := s.ensureBucket(ctx); err != nil {
		return err
	}
	if _, err := s.client.PutObject(ctx, s.bucket, objectKey, source, size, minio.PutObjectOptions{
		ContentType: "application/zip",
	}); err != nil {
		return fmt.Errorf("store ZIP artifact: %w", err)
	}
	return nil
}

func (s *S3Store) Delete(ctx context.Context, objectKey string) error {
	if err := s.client.RemoveObject(ctx, s.bucket, objectKey, minio.RemoveObjectOptions{}); err != nil {
		return fmt.Errorf("remove ZIP artifact: %w", err)
	}
	return nil
}

func (s *S3Store) ensureBucket(ctx context.Context) error {
	exists, err := s.client.BucketExists(ctx, s.bucket)
	if err != nil {
		return fmt.Errorf("check artifact bucket: %w", err)
	}
	if exists {
		return nil
	}
	if err := s.client.MakeBucket(ctx, s.bucket, minio.MakeBucketOptions{}); err != nil {
		exists, checkErr := s.client.BucketExists(ctx, s.bucket)
		if checkErr == nil && exists {
			return nil
		}
		return fmt.Errorf("create artifact bucket: %w", err)
	}
	return nil
}

func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}
