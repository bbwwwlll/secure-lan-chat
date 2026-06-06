package crypto

import (
	"encoding/base64"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func TestEncryptorUsesStandardChaChaNonceSize(t *testing.T) {
	key := make([]byte, chacha20poly1305.KeySize)
	enc, err := NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor error: %v", err)
	}

	nonceB64, ciphertextB64, err := enc.Encrypt([]byte("hello"))
	if err != nil {
		t.Fatalf("Encrypt error: %v", err)
	}

	nonce, err := base64.StdEncoding.DecodeString(nonceB64)
	if err != nil {
		t.Fatalf("failed to decode nonce: %v", err)
	}
	if len(nonce) != chacha20poly1305.NonceSize {
		t.Fatalf("expected nonce length %d, got %d", chacha20poly1305.NonceSize, len(nonce))
	}

	plaintext, err := enc.Decrypt(nonceB64, ciphertextB64)
	if err != nil {
		t.Fatalf("Decrypt error: %v", err)
	}
	if string(plaintext) != "hello" {
		t.Fatalf("expected plaintext %q, got %q", "hello", string(plaintext))
	}
}

func TestDecryptWrongNonceLengthReturnsError(t *testing.T) {
	key := make([]byte, chacha20poly1305.KeySize)
	enc, err := NewEncryptor(key)
	if err != nil {
		t.Fatalf("NewEncryptor error: %v", err)
	}

	_, ciphertextB64, err := enc.Encrypt([]byte("hello"))
	if err != nil {
		t.Fatalf("Encrypt error: %v", err)
	}

	wrongNonce := base64.StdEncoding.EncodeToString(make([]byte, chacha20poly1305.NonceSizeX))
	if _, err := enc.Decrypt(wrongNonce, ciphertextB64); err == nil {
		t.Fatal("expected wrong nonce length error")
	} else if !strings.Contains(err.Error(), "invalid nonce length") {
		t.Fatalf("expected invalid nonce length error, got %v", err)
	}
}
