package deploymentsecret

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestBoxEncryptDecryptAndBindAssociatedData(t *testing.T) {
	box, err := NewFromBase64(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := box.Encrypt("sensitive-value", "org/env/KEY")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(encrypted, "sensitive-value") {
		t.Fatal("ciphertext contains plaintext")
	}
	decrypted, err := box.Decrypt(encrypted, "org/env/KEY")
	if err != nil || decrypted != "sensitive-value" {
		t.Fatalf("decrypt = (%q, %v)", decrypted, err)
	}
	if _, err := box.Decrypt(encrypted, "other-org/env/KEY"); err == nil {
		t.Fatal("ciphertext was accepted with different associated data")
	}
}

func TestNewFromBase64RejectsInvalidKeyLength(t *testing.T) {
	_, err := NewFromBase64(base64.StdEncoding.EncodeToString([]byte("short")))
	if err == nil {
		t.Fatal("invalid key length was accepted")
	}
}
