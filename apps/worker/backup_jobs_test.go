package main

import (
	"reflect"
	"testing"
)

func TestBoundedBufferKeepsOnlyConfiguredLimit(t *testing.T) {
	buffer := &boundedBuffer{limit: 5}
	written, err := buffer.Write([]byte("abcdefgh"))
	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if written != 8 {
		t.Fatalf("Write() wrote %d bytes, want 8", written)
	}
	if got := buffer.String(); got != "abcde" {
		t.Fatalf("String() = %q, want %q", got, "abcde")
	}
}

func TestBoundedBufferAcceptsWritesAfterLimit(t *testing.T) {
	buffer := &boundedBuffer{limit: 4}
	_, _ = buffer.Write([]byte("abc"))
	written, err := buffer.Write([]byte("def"))
	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if written != 3 || buffer.String() != "abcd" {
		t.Fatalf("second Write() = (%d, %q), want (3, %q)", written, buffer.String(), "abcd")
	}
}

func TestPostgresEnvironment(t *testing.T) {
	got, err := postgresEnvironment("postgres://backup:p%40ss@db.internal:5544/control?sslmode=verify-full")
	if err != nil {
		t.Fatalf("postgresEnvironment() error = %v", err)
	}
	want := []string{
		"PGHOST=db.internal",
		"PGPORT=5544",
		"PGUSER=backup",
		"PGPASSWORD=p@ss",
		"PGDATABASE=control",
		"PGSSLMODE=verify-full",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("postgresEnvironment() = %#v, want %#v", got, want)
	}
}

func TestPostgresEnvironmentRejectsInvalidURLs(t *testing.T) {
	for _, value := range []string{
		"",
		"mysql://backup:secret@db.internal/control",
		"postgres://backup:secret@db.internal",
		"postgres://@db.internal/control",
		"postgres://backup:secret@db.internal:invalid/control",
	} {
		t.Run(value, func(t *testing.T) {
			if _, err := postgresEnvironment(value); err == nil {
				t.Fatal("postgresEnvironment() succeeded for invalid URL")
			}
		})
	}
}
