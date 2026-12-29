package main

import "testing"

func TestNormalizeDockerHubImage(t *testing.T) {
	got, err := normalizeDockerHubImage("nginx:stable")
	if err != nil {
		t.Fatal(err)
	}
	if got != "docker.io/library/nginx:stable" {
		t.Fatalf("normalized image = %q", got)
	}
}

func TestNormalizeDockerHubImageRejectsExternalRegistry(t *testing.T) {
	if _, err := normalizeDockerHubImage("registry.example.invalid/acme/app:latest"); err == nil {
		t.Fatal("external registry image was accepted")
	}
}
