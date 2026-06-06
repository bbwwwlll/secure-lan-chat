// Package identity 管理本地用户身份和 Ed25519 长期密钥
package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/term"
)

var ErrUnlockIdentity = errors.New("invalid passphrase or corrupted identity file")

// KDFParams 描述用于私钥加密的 Argon2id 参数。
type KDFParams struct {
	Name      string `json:"name"`
	Salt      string `json:"salt"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memoryKiB"`
	Threads   uint8  `json:"threads"`
	KeyLen    uint32 `json:"keyLen"`
}

// AEADParams 描述用于私钥加密的 AEAD 参数。
type AEADParams struct {
	Name  string `json:"name"`
	Nonce string `json:"nonce"`
}

// Identity 代表本地用户身份
type Identity struct {
	Version             int        `json:"version"`
	Username            string     `json:"username"`
	PublicKey           string     `json:"publicKey"`
	EncryptedPrivateKey string     `json:"encryptedPrivateKey,omitempty"`
	KDF                 KDFParams  `json:"kdf,omitempty"`
	AEAD                AEADParams `json:"aead,omitempty"`
	CreatedAt           string     `json:"createdAt"`
	PrivateKey          string     `json:"privateKey,omitempty"`

	publicKeyRaw  ed25519.PublicKey
	privateKeyRaw ed25519.PrivateKey
}

const (
	identityVersion           = 3
	identityKDFName           = "argon2id"
	identityAEADName          = "xchacha20-poly1305"
	identityKDFTime    uint32 = 3
	identityKDFMemory  uint32 = 65536
	identityKDFThreads        = 4
	identityKDFKeyLen  uint32 = 32
	identitySaltLen           = 16
)

// NewIdentity 生成新身份和 Ed25519 密钥对。
func NewIdentity(username string) (*Identity, error) {
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate ed25519 key pair: %w", err)
	}

	pubKeyB64 := base64.StdEncoding.EncodeToString(pubKey)

	return &Identity{
		Version:       identityVersion,
		Username:      username,
		PublicKey:     pubKeyB64,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		publicKeyRaw:  pubKey,
		privateKeyRaw: privKey,
	}, nil
}

// NewIdentityFromBase64 从 base64 编码的公钥创建身份对象（仅用于验证对方身份）。
func NewIdentityFromBase64(username string, pubKeyB64 string) (*Identity, error) {
	pubKeyRaw, err := base64.StdEncoding.DecodeString(pubKeyB64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key: %w", err)
	}

	if len(pubKeyRaw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key size: %d", len(pubKeyRaw))
	}

	return &Identity{
		Username:     username,
		PublicKey:    pubKeyB64,
		publicKeyRaw: ed25519.PublicKey(pubKeyRaw),
	}, nil
}

// LoadOrCreate 从文件加载身份，或创建新身份。
func LoadOrCreate(username string, identityPath string) (*Identity, error) {
	if username == "" {
		return nil, fmt.Errorf("--user must be specified")
	}

	resolvedPath, err := resolveIdentityPath(identityPath)
	if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(resolvedPath)
	if err == nil {
		var id Identity
		if err := json.Unmarshal(data, &id); err != nil {
			return nil, fmt.Errorf("failed to parse identity file: %w", err)
		}

		if id.Username != username {
			return nil, fmt.Errorf("identity file username mismatch: file has %q, but --user is %q", id.Username, username)
		}

		if id.Version == identityVersion {
			return loadVersion3Identity(&id, resolvedPath)
		}

		return migrateLegacyIdentity(&id, resolvedPath)
	}

	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("failed to read identity file: %w", err)
	}

	return createNewEncryptedIdentity(username, resolvedPath)
}

// LoadOrCreateWithPassphrase loads, creates, or migrates an identity using a caller-provided passphrase.
func LoadOrCreateWithPassphrase(username string, identityPath string, passphrase []byte) (*Identity, error) {
	if username == "" {
		return nil, fmt.Errorf("--user must be specified")
	}
	if len(passphrase) == 0 {
		return nil, fmt.Errorf("passphrase must not be empty")
	}

	resolvedPath, err := resolveIdentityPath(identityPath)
	if err != nil {
		return nil, err
	}

	passphraseCopy := append([]byte(nil), passphrase...)
	defer zeroBytes(passphraseCopy)

	data, err := os.ReadFile(resolvedPath)
	if err == nil {
		var id Identity
		if err := json.Unmarshal(data, &id); err != nil {
			return nil, fmt.Errorf("failed to parse identity file: %w", err)
		}

		if id.Username != username {
			return nil, fmt.Errorf("identity file username mismatch: file has %q, but --user is %q", id.Username, username)
		}

		if id.Version == identityVersion {
			return loadVersion3IdentityWithPassphrase(&id, passphraseCopy)
		}

		return migrateLegacyIdentityWithPassphrase(&id, resolvedPath, passphraseCopy)
	}

	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("failed to read identity file: %w", err)
	}

	id, err := NewIdentity(username)
	if err != nil {
		return nil, err
	}
	if err := id.EncryptPrivateKey(passphraseCopy); err != nil {
		return nil, err
	}
	if err := id.Save(resolvedPath); err != nil {
		return nil, fmt.Errorf("failed to save new identity: %w", err)
	}
	return id, nil
}

func resolveIdentityPath(identityPath string) (string, error) {
	if identityPath != "" {
		return identityPath, nil
	}

	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("failed to get home directory: %w", err)
	}
	return filepath.Join(homeDir, ".secure-lan-chat", "identity.json"), nil
}

func createNewEncryptedIdentity(username, identityPath string) (*Identity, error) {
	fmt.Printf("Creating new local identity for user: %s\n", username)
	passphrase, err := promptNewPassphrase()
	if err != nil {
		return nil, err
	}
	defer zeroBytes(passphrase)

	id, err := NewIdentity(username)
	if err != nil {
		return nil, err
	}

	if err := id.EncryptPrivateKey(passphrase); err != nil {
		return nil, err
	}

	if err := id.Save(identityPath); err != nil {
		return nil, fmt.Errorf("failed to save new identity: %w", err)
	}

	fmt.Printf("Generated new encrypted identity for user %q at %s\n", username, identityPath)
	return id, nil
}

func loadVersion3Identity(id *Identity, identityPath string) (*Identity, error) {
	fmt.Printf("Unlock local identity for user: %s\n", id.Username)
	passphrase, err := promptPassphrase("Passphrase: ")
	if err != nil {
		return nil, err
	}
	defer zeroBytes(passphrase)

	return loadVersion3IdentityWithPassphrase(id, passphrase)
}

func loadVersion3IdentityWithPassphrase(id *Identity, passphrase []byte) (*Identity, error) {
	if id.PrivateKey != "" {
		return nil, fmt.Errorf("identity file version %d must not contain plaintext privateKey", identityVersion)
	}

	if id.EncryptedPrivateKey == "" || id.KDF.Name == "" || id.AEAD.Name == "" {
		return nil, fmt.Errorf("invalid version %d identity file", identityVersion)
	}
	if err := id.validateEncryptionParams(); err != nil {
		return nil, fmt.Errorf("invalid version %d identity file: %w", identityVersion, err)
	}

	privKeyRaw, err := id.decryptPrivateKey(passphrase)
	if err != nil {
		return nil, ErrUnlockIdentity
	}

	pubKeyRaw, err := base64.StdEncoding.DecodeString(id.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key: %w", err)
	}

	id.publicKeyRaw = ed25519.PublicKey(pubKeyRaw)
	id.privateKeyRaw = ed25519.PrivateKey(privKeyRaw)

	return id, nil
}

func migrateLegacyIdentity(id *Identity, identityPath string) (*Identity, error) {
	fmt.Printf("Migrating legacy plaintext identity for user: %s\n", id.Username)
	passphrase, err := promptNewPassphrase()
	if err != nil {
		return nil, err
	}
	defer zeroBytes(passphrase)

	return migrateLegacyIdentityWithPassphrase(id, identityPath, passphrase)
}

func migrateLegacyIdentityWithPassphrase(id *Identity, identityPath string, passphrase []byte) (*Identity, error) {
	if id.PrivateKey == "" {
		return nil, fmt.Errorf("legacy identity file missing plaintext privateKey")
	}

	pubKeyRaw, err := base64.StdEncoding.DecodeString(id.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key: %w", err)
	}
	if len(pubKeyRaw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid public key size: %d", len(pubKeyRaw))
	}

	privKeyRaw, err := base64.StdEncoding.DecodeString(id.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode legacy private key: %w", err)
	}
	if len(privKeyRaw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid legacy private key size: %d", len(privKeyRaw))
	}

	id.Version = identityVersion
	id.publicKeyRaw = ed25519.PublicKey(pubKeyRaw)
	id.privateKeyRaw = ed25519.PrivateKey(privKeyRaw)
	id.PrivateKey = ""

	if err := id.EncryptPrivateKey(passphrase); err != nil {
		return nil, err
	}

	backupPath := identityPath + ".bak"
	oldData, err := os.ReadFile(identityPath)
	if err == nil {
		if err := os.WriteFile(backupPath, oldData, 0600); err != nil {
			return nil, fmt.Errorf("failed to create identity backup: %w", err)
		}
	} else {
		return nil, fmt.Errorf("failed to read legacy identity file for backup: %w", err)
	}

	if err := id.Save(identityPath); err != nil {
		return nil, fmt.Errorf("failed to save migrated identity: %w", err)
	}

	fmt.Printf("Migrated legacy identity to encrypted version %d and backed up old file to %s\n", identityVersion, backupPath)
	return id, nil
}

func promptPassphrase(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	passphrase, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("failed to read password: %w", err)
	}
	return bytes.TrimRight(passphrase, "\r\n"), nil
}

func promptNewPassphrase() ([]byte, error) {
	first, err := promptPassphrase("Set local identity passphrase: ")
	if err != nil {
		return nil, err
	}
	second, err := promptPassphrase("Confirm local identity passphrase: ")
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(first, second) {
		return nil, errors.New("passwords do not match")
	}
	if len(first) == 0 {
		return nil, errors.New("password must not be empty")
	}
	return first, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (id *Identity) EncryptPrivateKey(passphrase []byte) error {
	if len(id.privateKeyRaw) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid private key size: %d", len(id.privateKeyRaw))
	}

	salt := make([]byte, identitySaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return fmt.Errorf("failed to generate salt: %w", err)
	}

	key := deriveKey(passphrase, salt)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return fmt.Errorf("failed to create AEAD: %w", err)
	}

	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("failed to generate nonce: %w", err)
	}

	ciphertext := aead.Seal(nil, nonce, id.privateKeyRaw, nil)

	id.EncryptedPrivateKey = base64.StdEncoding.EncodeToString(ciphertext)
	id.KDF = KDFParams{
		Name:      identityKDFName,
		Salt:      base64.StdEncoding.EncodeToString(salt),
		Time:      identityKDFTime,
		MemoryKiB: identityKDFMemory,
		Threads:   identityKDFThreads,
		KeyLen:    identityKDFKeyLen,
	}
	id.AEAD = AEADParams{
		Name:  identityAEADName,
		Nonce: base64.StdEncoding.EncodeToString(nonce),
	}
	id.PrivateKey = ""
	return nil
}

func (id *Identity) decryptPrivateKey(passphrase []byte) ([]byte, error) {
	if id.KDF.Name != identityKDFName {
		return nil, fmt.Errorf("unsupported KDF name: %s", id.KDF.Name)
	}
	if id.AEAD.Name != identityAEADName {
		return nil, fmt.Errorf("unsupported AEAD name: %s", id.AEAD.Name)
	}

	salt, err := base64.StdEncoding.DecodeString(id.KDF.Salt)
	if err != nil {
		return nil, fmt.Errorf("failed to decode salt: %w", err)
	}
	if len(salt) != 16 && len(salt) != 32 {
		return nil, fmt.Errorf("invalid salt size: %d", len(salt))
	}

	key := deriveKeyWithParams(passphrase, salt, id.KDF)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create AEAD: %w", err)
	}

	nonce, err := base64.StdEncoding.DecodeString(id.AEAD.Nonce)
	if err != nil {
		return nil, fmt.Errorf("failed to decode nonce: %w", err)
	}
	if len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, fmt.Errorf("invalid nonce size: %d", len(nonce))
	}

	ciphertext, err := base64.StdEncoding.DecodeString(id.EncryptedPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode encrypted private key: %w", err)
	}

	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt private key: %w", err)
	}
	if len(plaintext) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid decrypted private key size: %d", len(plaintext))
	}

	return plaintext, nil
}

func (id *Identity) validateEncryptionParams() error {
	if id.KDF.Name != identityKDFName {
		return fmt.Errorf("unsupported KDF name: %s", id.KDF.Name)
	}
	if id.AEAD.Name != identityAEADName {
		return fmt.Errorf("unsupported AEAD name: %s", id.AEAD.Name)
	}
	if id.KDF.Time == 0 || id.KDF.MemoryKiB == 0 || id.KDF.Threads == 0 {
		return fmt.Errorf("invalid KDF cost parameters")
	}
	if id.KDF.KeyLen != identityKDFKeyLen {
		return fmt.Errorf("invalid KDF key length: %d", id.KDF.KeyLen)
	}
	return nil
}

func deriveKey(passphrase, salt []byte) []byte {
	return argon2.IDKey(passphrase, salt, identityKDFTime, identityKDFMemory, identityKDFThreads, identityKDFKeyLen)
}

func deriveKeyWithParams(passphrase, salt []byte, params KDFParams) []byte {
	return argon2.IDKey(passphrase, salt, params.Time, params.MemoryKiB, params.Threads, params.KeyLen)
}

// Save 保存身份到文件
func (id *Identity) Save(identityPath string) error {
	dir := filepath.Dir(identityPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("failed to create identity directory: %w", err)
	}
	if err := chmodBestEffort(dir, 0700); err != nil {
		return fmt.Errorf("failed to secure identity directory: %w", err)
	}

	data, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal identity: %w", err)
	}

	if err := os.WriteFile(identityPath, data, 0600); err != nil {
		return fmt.Errorf("failed to write identity file: %w", err)
	}
	if err := chmodBestEffort(identityPath, 0600); err != nil {
		return fmt.Errorf("failed to secure identity file: %w", err)
	}

	return nil
}

func chmodBestEffort(path string, mode os.FileMode) error {
	if runtime.GOOS == "windows" {
		_ = os.Chmod(path, mode)
		return nil
	}
	return os.Chmod(path, mode)
}

// GetPublicKeyRaw 获取原始 Ed25519 公钥
func (id *Identity) GetPublicKeyRaw() ed25519.PublicKey {
	return id.publicKeyRaw
}

// GetPrivateKeyRaw 获取原始 Ed25519 私钥
func (id *Identity) GetPrivateKeyRaw() ed25519.PrivateKey {
	return id.privateKeyRaw
}

// Sign 使用私钥对数据签名
func (id *Identity) Sign(data []byte) ([]byte, error) {
	if id.privateKeyRaw == nil {
		return nil, fmt.Errorf("private key not loaded")
	}
	return ed25519.Sign(id.privateKeyRaw, data), nil
}

// Verify 验证签名
func (id *Identity) Verify(data []byte, signature []byte) bool {
	if id.publicKeyRaw == nil {
		return false
	}
	return ed25519.Verify(id.publicKeyRaw, data, signature)
}

// GetFingerprint 计算身份公钥的 SHA-256 指纹
// 返回前 16 字节的十六进制表示，格式为 "xxxx:xxxx:..."
func (id *Identity) GetFingerprint() string {
	hash := sha256.Sum256(id.publicKeyRaw)
	hex := hex.EncodeToString(hash[:16])
	var fingerprint string
	for i := 0; i < len(hex); i += 4 {
		if i > 0 {
			fingerprint += ":"
		}
		fingerprint += hex[i : i+4]
	}
	return fingerprint
}
