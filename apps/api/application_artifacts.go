package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	infrapilot_artifact "github.com/infrapilot/infrapilot/internal/artifact"
)

const (
	artifactMultipartOverhead    int64 = 1 * 1024 * 1024
	maxApplicationArtifactBytes  int64 = 1 * 1024 * 1024 * 1024
	maxApplicationArtifactCount        = 100
	maxConcurrentArtifactUploads       = 4
)

var artifactUploadSlots = make(chan struct{}, maxConcurrentArtifactUploads)

type receivedArtifactZip struct {
	file      *os.File
	filename  string
	size      int64
	checksum  string
	fileCount int
	expanded  int64
}

func (a *API) applicationArtifacts(w http.ResponseWriter, r *http.Request, applicationID uuid.UUID) {
	if r.Method == http.MethodGet {
		if !a.requirePermission(r, "deployment.read") {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
			return
		}
		if !a.requireArtifactApplication(w, r, applicationID) {
			return
		}
		rows, err := a.db.Query(r.Context(), `SELECT id,original_filename,content_type,size_bytes,
			expanded_size_bytes,file_count,checksum_sha256,created_at
			FROM application_artifacts WHERE application_id=$1 AND organization_id=$2
			ORDER BY created_at DESC LIMIT 100`, applicationID, claimsFrom(r).OrgID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not list application artifacts"})
			return
		}
		defer rows.Close()
		data := make([]map[string]any, 0)
		for rows.Next() {
			var id, filename, contentType, checksum string
			var size, expanded int64
			var fileCount int
			var createdAt time.Time
			if err := rows.Scan(&id, &filename, &contentType, &size, &expanded, &fileCount, &checksum, &createdAt); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read application artifacts"})
				return
			}
			data = append(data, map[string]any{
				"id": id, "filename": filename, "content_type": contentType, "size_bytes": size,
				"expanded_size_bytes": expanded, "file_count": fileCount,
				"checksum_sha256": strings.TrimSpace(checksum), "created_at": createdAt,
			})
		}
		if err := rows.Err(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read application artifacts"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": data})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !a.requirePermission(r, "deployment.create") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	if !a.requireArtifactApplication(w, r, applicationID) {
		return
	}
	if a.artifactStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "artifact object storage is not configured"})
		return
	}
	select {
	case artifactUploadSlots <- struct{}{}:
		defer func() { <-artifactUploadSlots }()
	default:
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many ZIP uploads; retry later"})
		return
	}
	idempotencyKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if len(idempotencyKey) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Idempotency-Key must not exceed 128 characters", "code": "VALIDATION_ERROR"})
		return
	}
	upload, status, err := receiveArtifactZip(w, r)
	if err != nil {
		message := "invalid ZIP upload"
		if status == http.StatusInternalServerError {
			message = "could not receive ZIP upload"
			log.Printf("receive application ZIP artifact: %v", err)
		} else {
			message = err.Error()
		}
		code := "VALIDATION_ERROR"
		if status >= http.StatusInternalServerError {
			code = "UPLOAD_ERROR"
		}
		writeJSON(w, status, map[string]any{"error": message, "code": code})
		return
	}
	defer removeReceivedArtifact(upload.file)

	claims := claimsFrom(r)
	tx, err := a.db.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "database unavailable"})
		return
	}
	defer tx.Rollback(r.Context())
	var lockedApplicationID uuid.UUID
	err = tx.QueryRow(r.Context(), `SELECT id FROM applications
		WHERE id=$1 AND organization_id=$2 FOR UPDATE`, applicationID, claims.OrgID).Scan(&lockedApplicationID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "application not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not lock application for artifact upload"})
		return
	}
	if idempotencyKey != "" {
		var existingID uuid.UUID
		var existingChecksum string
		err := tx.QueryRow(r.Context(), `SELECT id,trim(checksum_sha256) FROM application_artifacts
			WHERE application_id=$1 AND organization_id=$2 AND idempotency_key=$3`,
			applicationID, claims.OrgID, idempotencyKey).Scan(&existingID, &existingChecksum)
		if err == nil {
			if existingChecksum != upload.checksum {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "Idempotency-Key was already used for a different ZIP"})
				return
			}
			if err := tx.Commit(r.Context()); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not finish artifact idempotency check"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"id": existingID, "status": "stored"})
			return
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not check artifact idempotency"})
			return
		}
	}
	var artifactCount int
	var currentStorageBytes int64
	if err := tx.QueryRow(r.Context(), `SELECT count(*),COALESCE(sum(size_bytes),0)
		FROM application_artifacts WHERE application_id=$1`, applicationID).
		Scan(&artifactCount, &currentStorageBytes); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not check application artifact quota"})
		return
	}
	if artifactCount >= maxApplicationArtifactCount || upload.size > maxApplicationArtifactBytes-currentStorageBytes {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "application artifact storage quota exceeded"})
		return
	}

	artifactID := uuid.New()
	objectKey := fmt.Sprintf("artifacts/%s/%s/%s.zip", claims.OrgID, applicationID, artifactID)
	if _, err := upload.file.Seek(0, io.SeekStart); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not read validated ZIP"})
		return
	}
	if err := a.artifactStore.Put(r.Context(), objectKey, upload.file, upload.size); err != nil {
		cleanupErr := cleanupArtifactObject(r.Context(), a.artifactStore, objectKey)
		if cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
		log.Printf("store application ZIP artifact %s: %v", artifactID, err)
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "could not store ZIP artifact"})
		return
	}
	command, err := tx.Exec(r.Context(), `INSERT INTO application_artifacts
		(id,application_id,organization_id,uploaded_by,original_filename,object_key,content_type,
		 size_bytes,expanded_size_bytes,file_count,checksum_sha256,idempotency_key)
		VALUES($1,$2,$3,$4,$5,$6,'application/zip',$7,$8,$9,$10,NULLIF($11,''))`,
		artifactID, applicationID, claims.OrgID, claims.UserID, upload.filename, objectKey,
		upload.size, upload.expanded, upload.fileCount, upload.checksum, idempotencyKey)
	if err != nil {
		cleanupErr := cleanupArtifactObject(r.Context(), a.artifactStore, objectKey)
		if cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
		log.Printf("save application ZIP artifact %s: %v", artifactID, err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not save ZIP artifact metadata"})
		return
	}
	if command.RowsAffected() != 1 {
		cleanupErr := cleanupArtifactObject(r.Context(), a.artifactStore, objectKey)
		if cleanupErr != nil {
			log.Printf("clean up unrecorded ZIP artifact %s: %v", artifactID, cleanupErr)
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not record ZIP artifact metadata"})
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		cleanupErr := cleanupArtifactObject(r.Context(), a.artifactStore, objectKey)
		if cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
		log.Printf("commit application ZIP artifact %s: %v", artifactID, err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not commit ZIP artifact metadata"})
		return
	}
	a.audit(r.Context(), claims.OrgID, claims.UserID, "application.artifact.upload", "application_artifact",
		artifactID.String(), "SUCCESS", r.RemoteAddr, map[string]any{
			"filename": upload.filename, "size_bytes": upload.size, "file_count": upload.fileCount,
			"checksum_sha256": upload.checksum,
		})
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": artifactID, "status": "stored", "filename": upload.filename,
		"size_bytes": upload.size, "expanded_size_bytes": upload.expanded,
		"file_count": upload.fileCount, "checksum_sha256": upload.checksum,
	})
}

func (a *API) applicationArtifactRoute(w http.ResponseWriter, r *http.Request, applicationID, artifactID uuid.UUID) {
	if r.Method != http.MethodDelete {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if !a.requirePermission(r, "deployment.create") {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden", "code": "FORBIDDEN"})
		return
	}
	if !a.requireArtifactApplication(w, r, applicationID) {
		return
	}
	if a.artifactStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "artifact object storage is not configured"})
		return
	}
	claims := claimsFrom(r)
	var objectKey string
	err := a.db.QueryRow(r.Context(), `SELECT object_key FROM application_artifacts
		WHERE id=$1 AND application_id=$2 AND organization_id=$3`,
		artifactID, applicationID, claims.OrgID).Scan(&objectKey)
	if errors.Is(err, pgx.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "artifact not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not load artifact"})
		return
	}
	if err := a.artifactStore.Delete(r.Context(), objectKey); err != nil {
		log.Printf("remove application ZIP artifact %s: %v", artifactID, err)
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "could not remove artifact from object storage"})
		return
	}
	command, err := a.db.Exec(r.Context(), `DELETE FROM application_artifacts
		WHERE id=$1 AND application_id=$2 AND organization_id=$3`, artifactID, applicationID, claims.OrgID)
	if err != nil {
		log.Printf("remove application ZIP artifact metadata %s after object deletion: %v", artifactID, err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "artifact object was removed but metadata cleanup failed"})
		return
	}
	if command.RowsAffected() != 1 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "artifact not found"})
		return
	}
	a.audit(r.Context(), claims.OrgID, claims.UserID, "application.artifact.delete", "application_artifact",
		artifactID.String(), "SUCCESS", r.RemoteAddr, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) requireArtifactApplication(w http.ResponseWriter, r *http.Request, applicationID uuid.UUID) bool {
	var exists bool
	err := a.db.QueryRow(r.Context(), `SELECT EXISTS(
		SELECT 1 FROM applications WHERE id=$1 AND organization_id=$2)`,
		applicationID, claimsFrom(r).OrgID).Scan(&exists)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "could not validate application"})
		return false
	}
	if !exists {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "application not found"})
		return false
	}
	return true
}

func receiveArtifactZip(w http.ResponseWriter, r *http.Request) (receivedArtifactZip, int, error) {
	if r.ContentLength > infrapilot_artifact.MaxArchiveBytes+artifactMultipartOverhead {
		return receivedArtifactZip{}, http.StatusRequestEntityTooLarge, errors.New("ZIP upload exceeds the 50 MiB limit")
	}
	r.Body = http.MaxBytesReader(w, r.Body, infrapilot_artifact.MaxArchiveBytes+artifactMultipartOverhead)
	contentType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || contentType != "multipart/form-data" {
		return receivedArtifactZip{}, http.StatusBadRequest, errors.New("upload must use multipart/form-data with a file field")
	}
	reader, err := r.MultipartReader()
	if err != nil {
		return receivedArtifactZip{}, http.StatusBadRequest, errors.New("invalid multipart upload")
	}
	part, err := reader.NextPart()
	if err != nil {
		return receivedArtifactZip{}, artifactUploadStatus(err), errors.New("upload must contain one ZIP file")
	}
	if part.FormName() != "file" || part.FileName() == "" {
		part.Close()
		return receivedArtifactZip{}, http.StatusBadRequest, errors.New("multipart upload must contain exactly one file field named file")
	}
	filename := strings.ReplaceAll(part.FileName(), "\\", "/")
	filename = path.Base(filename)
	if filename == "." || len(filename) > 255 || !strings.EqualFold(path.Ext(filename), ".zip") {
		part.Close()
		return receivedArtifactZip{}, http.StatusBadRequest, errors.New("filename must end in .zip and be at most 255 bytes")
	}
	for _, character := range filename {
		if unicode.IsControl(character) {
			part.Close()
			return receivedArtifactZip{}, http.StatusBadRequest, errors.New("filename contains control characters")
		}
	}
	if partType := strings.TrimSpace(part.Header.Get("Content-Type")); partType != "" {
		mediaType, _, parseErr := mime.ParseMediaType(partType)
		if parseErr != nil || (mediaType != "application/zip" &&
			mediaType != "application/x-zip-compressed" && mediaType != "application/octet-stream") {
			part.Close()
			return receivedArtifactZip{}, http.StatusBadRequest, errors.New("file content type must be ZIP")
		}
	}
	file, err := os.CreateTemp("", "infrapilot-artifact-*.zip")
	if err != nil {
		part.Close()
		return receivedArtifactZip{}, http.StatusInternalServerError, err
	}
	cleanup := func() {
		if closeErr := file.Close(); closeErr != nil {
			log.Printf("close temporary ZIP upload: %v", closeErr)
		}
		if removeErr := os.Remove(file.Name()); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			log.Printf("remove temporary ZIP upload: %v", removeErr)
		}
	}
	size, err := io.Copy(file, io.LimitReader(part, infrapilot_artifact.MaxArchiveBytes+1))
	if err != nil {
		part.Close()
		cleanup()
		return receivedArtifactZip{}, artifactUploadStatus(err), errors.New("could not read ZIP upload")
	}
	if size > infrapilot_artifact.MaxArchiveBytes {
		part.Close()
		cleanup()
		return receivedArtifactZip{}, http.StatusRequestEntityTooLarge, errors.New("ZIP upload exceeds the 50 MiB limit")
	}
	if err := part.Close(); err != nil {
		cleanup()
		return receivedArtifactZip{}, artifactUploadStatus(err), errors.New("invalid multipart file data")
	}
	if _, err := reader.NextPart(); !errors.Is(err, io.EOF) {
		cleanup()
		if err == nil {
			return receivedArtifactZip{}, http.StatusBadRequest, errors.New("upload must contain exactly one file")
		}
		return receivedArtifactZip{}, artifactUploadStatus(err), errors.New("invalid multipart upload")
	}
	stats, err := infrapilot_artifact.ValidateZip(file, size)
	if err != nil {
		cleanup()
		return receivedArtifactZip{}, http.StatusBadRequest, err
	}
	hasher := sha256.New()
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return receivedArtifactZip{}, http.StatusInternalServerError, err
	}
	copied, err := io.Copy(hasher, io.LimitReader(file, size+1))
	if err != nil || copied != size {
		cleanup()
		if err == nil {
			err = errors.New("ZIP upload size changed while validating")
		}
		return receivedArtifactZip{}, http.StatusInternalServerError, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return receivedArtifactZip{}, http.StatusInternalServerError, err
	}
	return receivedArtifactZip{
		file: file, filename: filename, size: size, checksum: hex.EncodeToString(hasher.Sum(nil)),
		fileCount: stats.FileCount, expanded: stats.ExpandedSizeBytes,
	}, 0, nil
}

func artifactUploadStatus(err error) int {
	var maxBytesError *http.MaxBytesError
	if errors.As(err, &maxBytesError) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}

func removeReceivedArtifact(file *os.File) {
	name := file.Name()
	if err := file.Close(); err != nil {
		log.Printf("close temporary ZIP upload: %v", err)
	}
	if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("remove temporary ZIP upload: %v", err)
	}
}

func cleanupArtifactObject(ctx context.Context, store infrapilot_artifact.Store, objectKey string) error {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := store.Delete(cleanupCtx, objectKey); err != nil {
		return fmt.Errorf("clean up partial ZIP object: %w", err)
	}
	return nil
}
