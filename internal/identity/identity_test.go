package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

func TestEncryptDecryptPrivateKey(t *testing.T) {
	id, err := NewIdentity("alice")
	if err != nil {
		t.Fatalf("NewIdentity error: %v", err)
	}

	passphrase := []byte("correct-horse-battery-staple")
	if err := id.EncryptPrivateKey(passphrase); err != nil {
		t.Fatalf("EncryptPrivateKey error: %v", err)
	}

	plaintext, err := id.decryptPrivateKey(passphrase)
	if err != nil {
		t.Fatalf("decryptPrivateKey error: %v", err)
	}

	if !bytes.Equal(plaintext, id.privateKeyRaw) {
		t.Fatalf("decrypted private key does not match original")
	}
}

func TestIdentityPrivateKeyEncryptionUsesXChaChaNonceSize(t *testing.T) {
	id, err := NewIdentity("alice")
	if err != nil {
		t.Fatalf("NewIdentity error: %v", err)
	}

	if err := id.EncryptPrivateKey([]byte("passphrase")); err != nil {
		t.Fatalf("EncryptPrivateKey error: %v", err)
	}

	nonce, err := base64.StdEncoding.DecodeString(id.AEAD.Nonce)
	if err != nil {
		t.Fatalf("failed to decode identity nonce: %v", err)
	}
	if len(nonce) != chacha20poly1305.NonceSizeX {
		t.Fatalf("expected identity nonce length %d, got %d", chacha20poly1305.NonceSizeX, len(nonce))
	}
}

func TestDecryptWithWrongPassphraseFails(t *testing.T) {
	id, err := NewIdentity("bob")
	if err != nil {
		t.Fatalf("NewIdentity error: %v", err)
	}

	correct := []byte("secure-pass-123")
	if err := id.EncryptPrivateKey(correct); err != nil {
		t.Fatalf("EncryptPrivateKey error: %v", err)
	}

	wrong := []byte("wrong-pass-456")
	if _, err := id.decryptPrivateKey(wrong); err == nil {
		t.Fatal("expected decryptPrivateKey to fail with wrong passphrase")
	}
}

func TestEncryptedIdentityJSONOmitsPrivateKey(t *testing.T) {
	id, err := NewIdentity("alice")
	if err != nil {
		t.Fatalf("NewIdentity error: %v", err)
	}

	if err := id.EncryptPrivateKey([]byte("passphrase")); err != nil {
		t.Fatalf("EncryptPrivateKey error: %v", err)
	}

	data, err := json.Marshal(id)
	if err != nil {
		t.Fatalf("marshal identity error: %v", err)
	}

	if strings.Contains(string(data), "privateKey") {
		t.Fatalf("encrypted identity JSON must not contain privateKey: %s", string(data))
	}
}

func TestFingerprintStable(t *testing.T) {
	id, err := NewIdentity("charlie")
	if err != nil {
		t.Fatalf("NewIdentity error: %v", err)
	}

	copyId, err := NewIdentityFromBase64(id.Username, id.PublicKey)
	if err != nil {
		t.Fatalf("NewIdentityFromBase64 error: %v", err)
	}

	if fingerprint := id.GetFingerprint(); fingerprint != copyId.GetFingerprint() {
		t.Fatalf("fingerprint mismatch: %s vs %s", fingerprint, copyId.GetFingerprint())
	}
}

func TestMigrationCreatesEncryptedIdentity(t *testing.T) {
	tmpDir := t.TempDir()
	identityPath := filepath.Join(tmpDir, "identity.json")
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey error: %v", err)
	}

	legacy := &Identity{
		Username:   "dave",
		PublicKey:  base64.StdEncoding.EncodeToString(pubKey),
		PrivateKey: base64.StdEncoding.EncodeToString(privKey),
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	data, err := json.MarshalIndent(legacy, "", "  ")
	if err != nil {
		t.Fatalf("failed to marshal legacy identity: %v", err)
	}
	if err := os.WriteFile(identityPath, data, 0600); err != nil {
		t.Fatalf("failed to write legacy identity: %v", err)
	}

	var loaded Identity
	if err := json.Unmarshal(data, &loaded); err != nil {
		t.Fatalf("failed to unmarshal legacy identity: %v", err)
	}

	migrated, err := migrateLegacyIdentityWithPassphrase(&loaded, identityPath, []byte("new-local-passphrase"))
	if err != nil {
		t.Fatalf("migrateLegacyIdentityWithPassphrase error: %v", err)
	}

	if migrated.Version != identityVersion {
		t.Fatalf("expected version %d, got %d", identityVersion, migrated.Version)
	}
	if migrated.PrivateKey != "" {
		t.Fatal("migrated identity must not keep plaintext privateKey")
	}
	if migrated.EncryptedPrivateKey == "" {
		t.Fatal("migrated identity missing encryptedPrivateKey")
	}

	newData, err := os.ReadFile(identityPath)
	if err != nil {
		t.Fatalf("failed to read migrated identity: %v", err)
	}
	if strings.Contains(string(newData), "privateKey") {
		t.Fatalf("migrated identity file must not contain privateKey: %s", string(newData))
	}

	backupData, err := os.ReadFile(identityPath + ".bak")
	if err != nil {
		t.Fatalf("failed to read migration backup: %v", err)
	}
	if !strings.Contains(string(backupData), "privateKey") {
		t.Fatal("migration backup should preserve legacy plaintext file")
	}

	decrypted, err := migrated.decryptPrivateKey([]byte("new-local-passphrase"))
	if err != nil {
		t.Fatalf("failed to decrypt migrated private key: %v", err)
	}
	if !bytes.Equal(decrypted, privKey) {
		t.Fatal("decrypted migrated private key does not match legacy private key")
	}
}
