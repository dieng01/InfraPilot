package agentpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"

	"github.com/google/uuid"
)

func TestIssueClientCertificate(t *testing.T) {
	authority, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	serverID := uuid.New()
	certificatePEM, certificate, err := authority.IssueClientCertificate(serverID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if certificate.Subject.CommonName != serverID.String() {
		t.Fatalf("certificate identity = %q, want %q", certificate.Subject.CommonName, serverID)
	}
	if len(certificate.URIs) != 1 || certificate.URIs[0].String() != "urn:infrapilot:server:"+serverID.String() {
		t.Fatalf("unexpected certificate URI identity: %v", certificate.URIs)
	}
	block, _ := pem.Decode(certificatePEM)
	if block == nil {
		t.Fatal("issued certificate was not PEM encoded")
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Verify(x509.VerifyOptions{Roots: authority.ClientCAs(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("issued certificate did not verify: %v", err)
	}
}

func TestLoadOrCreateDoesNotReplacePartialCA(t *testing.T) {
	dir := t.TempDir()
	if err := writeExclusive(dir+"/"+certificateFile, []byte("certificate"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("LoadOrCreate accepted an incomplete CA")
	}
}
