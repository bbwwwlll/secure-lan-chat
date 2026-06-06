package session

import (
	"encoding/base64"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func TestEncryptMessageDoesNotPanicAndDecrypts(t *testing.T) {
	sessionKey := make([]byte, chacha20poly1305.KeySize)
	sess, err := NewSession(sessionKey)
	if err != nil {
		t.Fatalf("NewSession error: %v", err)
	}

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("EncryptMessage panicked: %v", r)
		}
	}()

	seq, nonceB64, ciphertextB64, err := sess.EncryptMessage([]byte("hello"))
	if err != nil {
		t.Fatalf("EncryptMessage error: %v", err)
	}
	if seq != 0 {
		t.Fatalf("expected first seq to be 0, got %d", seq)
	}

	nonce, err := base64.StdEncoding.DecodeString(nonceB64)
	if err != nil {
		t.Fatalf("failed to decode nonce: %v", err)
	}
	if len(nonce) != chacha20poly1305.NonceSize {
		t.Fatalf("expected message nonce length %d, got %d", chacha20poly1305.NonceSize, len(nonce))
	}

	plaintext, err := sess.DecryptMessage(seq, nonceB64, ciphertextB64)
	if err != nil {
		t.Fatalf("DecryptMessage error: %v", err)
	}
	if string(plaintext) != "hello" {
		t.Fatalf("expected plaintext %q, got %q", "hello", string(plaintext))
	}
}
