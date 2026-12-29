package artifact

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"os"
	"strings"
	"testing"
)

func TestValidateZipAcceptsBoundedSourceArchive(t *testing.T) {
	data := makeZipEntries(t, []zipEntry{
		{name: "src/", mode: os.ModeDir | 0755},
		{name: "src/main.go", data: "package main\n"},
		{name: "README.md", data: "example source"},
	})
	stats, err := ValidateZip(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if stats.FileCount != 2 || stats.ExpandedSizeBytes != int64(len("package main\n")+len("example source")) {
		t.Fatalf("ZIP stats = %#v", stats)
	}
}

func TestValidateZipRejectsUnsafeEntries(t *testing.T) {
	tests := []struct {
		name    string
		entries []zipEntry
	}{
		{name: "path traversal", entries: []zipEntry{{name: "../outside.txt", data: "escape"}}},
		{name: "absolute path", entries: []zipEntry{{name: "/outside.txt", data: "escape"}}},
		{name: "backslash path", entries: []zipEntry{{name: `..\outside.txt`, data: "escape"}}},
		{name: "symlink", entries: []zipEntry{{name: "link", data: "target", mode: os.ModeSymlink | 0777}}},
		{name: "compression bomb ratio", entries: []zipEntry{{name: "large.txt", data: strings.Repeat("x", 20*1024)}}},
		{name: "duplicate path", entries: []zipEntry{{name: "same.txt", data: "one"}, {name: "same.txt", data: "two"}}},
		{name: "file parent collision", entries: []zipEntry{{name: "folder", data: "file"}, {name: "folder/child.txt", data: "child"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data := makeZipEntries(t, test.entries)
			if _, err := ValidateZip(bytes.NewReader(data), int64(len(data))); err == nil {
				t.Fatal("unsafe ZIP archive was accepted")
			}
		})
	}
}

func TestValidateZipRejectsMalformedAndOversizedArchives(t *testing.T) {
	if _, err := ValidateZip(bytes.NewReader([]byte("not a zip")), int64(len("not a zip"))); err == nil {
		t.Fatal("invalid ZIP data was accepted")
	}
	if _, err := ValidateZip(bytes.NewReader(nil), MaxArchiveBytes+1); err == nil {
		t.Fatal("oversized ZIP archive was accepted")
	}
	data := makeZipEntries(t, []zipEntry{{name: "large.txt", data: strings.Repeat("x", 20*1024)}})
	for offset := 0; offset+30 <= len(data); offset++ {
		if binary.LittleEndian.Uint32(data[offset:offset+4]) == 0x04034b50 {
			binary.LittleEndian.PutUint32(data[offset+22:offset+26], 1)
		}
		if offset+46 <= len(data) && binary.LittleEndian.Uint32(data[offset:offset+4]) == 0x02014b50 {
			binary.LittleEndian.PutUint32(data[offset+24:offset+28], 1)
		}
	}
	if _, err := ValidateZip(bytes.NewReader(data), int64(len(data))); err == nil {
		t.Fatal("entry that expands beyond its declared size was accepted")
	}
}

type zipEntry struct {
	name string
	data string
	mode os.FileMode
}

func makeZipEntries(t *testing.T, entries []zipEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate}
		if entry.mode != 0 {
			header.SetMode(entry.mode)
		}
		file, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte(entry.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}
