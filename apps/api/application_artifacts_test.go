package main

import (
	"archive/zip"
	"bytes"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"

	infrapilot_artifact "github.com/infrapilot/infrapilot/internal/artifact"
)

func TestReceiveArtifactZipValidatesUploadAndArchive(t *testing.T) {
	archive := testArtifactZip(t, "src/main.go", "package main\n")
	body, contentType := multipartArtifactBody(t, "source.zip", "application/zip", archive)
	request := httptest.NewRequest(http.MethodPost, "/artifacts", body)
	request.Header.Set("Content-Type", contentType)
	upload, status, err := receiveArtifactZip(httptest.NewRecorder(), request)
	if err != nil {
		t.Fatalf("receive valid ZIP: status=%d err=%v", status, err)
	}
	defer removeReceivedArtifact(upload.file)
	if upload.filename != "source.zip" || upload.size != int64(len(archive)) ||
		upload.fileCount != 1 || upload.expanded != int64(len("package main\n")) || len(upload.checksum) != 64 {
		t.Fatalf("received ZIP metadata = %#v", upload)
	}
}

func TestReceiveArtifactZipRejectsInvalidUploadForms(t *testing.T) {
	validArchive := testArtifactZip(t, "src/main.go", "package main\n")
	tests := []struct {
		name        string
		filename    string
		contentType string
		files       []string
		wantStatus  int
	}{
		{name: "wrong filename type", filename: "source.txt", contentType: "application/zip", files: []string{"file"}, wantStatus: http.StatusBadRequest},
		{name: "wrong file mime", filename: "source.zip", contentType: "text/plain", files: []string{"file"}, wantStatus: http.StatusBadRequest},
		{name: "invalid zip data", filename: "source.zip", contentType: "application/zip", files: []string{"file"}, wantStatus: http.StatusBadRequest},
		{name: "extra multipart field", filename: "source.zip", contentType: "application/zip", files: []string{"file", "other"}, wantStatus: http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data := validArchive
			if test.name == "invalid zip data" {
				data = []byte("not a zip archive")
			}
			body, contentType := multipartArtifactBody(t, test.filename, test.contentType, data, test.files...)
			request := httptest.NewRequest(http.MethodPost, "/artifacts", body)
			request.Header.Set("Content-Type", contentType)
			upload, status, err := receiveArtifactZip(httptest.NewRecorder(), request)
			if err == nil {
				removeReceivedArtifact(upload.file)
				t.Fatal("invalid upload was accepted")
			}
			if status != test.wantStatus {
				t.Fatalf("status = %d, want %d: %v", status, test.wantStatus, err)
			}
		})
	}
}

func TestReceiveArtifactZipRejectsExcessiveRequestSize(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/artifacts", strings.NewReader(""))
	request.ContentLength = infrapilot_artifact.MaxArchiveBytes + artifactMultipartOverhead + 1
	_, status, err := receiveArtifactZip(httptest.NewRecorder(), request)
	if err == nil || status != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized request status=%d err=%v", status, err)
	}
}

func multipartArtifactBody(t *testing.T, filename, fileType string, data []byte, fields ...string) (*bytes.Buffer, string) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if len(fields) == 0 {
		fields = []string{"file"}
	}
	for index, field := range fields {
		name := filename
		if index > 0 {
			name = "extra.txt"
		}
		header := make(textproto.MIMEHeader)
		header.Set("Content-Disposition", mime.FormatMediaType("form-data", map[string]string{
			"name": field, "filename": name,
		}))
		header.Set("Content-Type", fileType)
		part, err := writer.CreatePart(header)
		if err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			if _, err := part.Write(data); err != nil {
				t.Fatal(err)
			}
		} else if _, err := part.Write([]byte("extra")); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return &body, writer.FormDataContentType()
}

func testArtifactZip(t *testing.T, name, content string) []byte {
	t.Helper()
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	file, err := writer.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}
