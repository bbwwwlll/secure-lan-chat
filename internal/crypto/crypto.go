package crypto

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

type KeyPair struct {
	PublicKey  [32]byte
	PrivateKey [32]byte
}

func GenerateKeyPair() (*KeyPair, error) {
	var privKey [32]byte
	if _, err := io.ReadFull(rand.Reader, privKey[:]); err != nil {
		return nil, fmt.Errorf("failed to generate private key: %w", err)
	}

	pubKey, err := curve25519.X25519(privKey[:], curve25519.Basepoint[:])
	if err != nil {
		return nil, fmt.Errorf("failed to compute public key: %w", err)
	}

	var publicKey [32]byte
	copy(publicKey[:], pubKey)

	return &KeyPair{
		PublicKey:  publicKey,
		PrivateKey: privKey,
	}, nil
}

func ComputeSharedSecret(privateKey [32]byte, peerPublicKey [32]byte) ([]byte, error) {
	shared, err := curve25519.X25519(privateKey[:], peerPublicKey[:])
	if err != nil {
		return nil, fmt.Errorf("failed to compute shared secret: %w", err)
	}
	return shared, nil
}

func DeriveSessionKey(sharedSecret []byte) ([]byte, error) {
	h := hkdf.New(sha256.New, sharedSecret, nil, []byte("secure-lan-chat-session-key"))
	sessionKey := make([]byte, 32)
	if _, err := io.ReadFull(h, sessionKey); err != nil {
		return nil, fmt.Errorf("failed to derive session key: %w", err)
	}
	return sessionKey, nil
}

type Encryptor struct {
	aead cipher.AEAD
}

func NewEncryptor(sessionKey []byte) (*Encryptor, error) {
	if len(sessionKey) != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("session key must be %d bytes, got %d", chacha20poly1305.KeySize, len(sessionKey))
	}

	aead, err := chacha20poly1305.New(sessionKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	return &Encryptor{aead: aead}, nil
}

func (e *Encryptor) Encrypt(plaintext []byte) (nonceB64 string, ciphertextB64 string, err error) {
	nonce := make([]byte, e.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", "", fmt.Errorf("failed to generate nonce: %w", err)
	}

	if len(nonce) != e.aead.NonceSize() {
		return "", "", fmt.Errorf("invalid nonce length: expected %d, got %d", e.aead.NonceSize(), len(nonce))
	}

	ciphertext := e.aead.Seal(nil, nonce, plaintext, nil)

	return base64.StdEncoding.EncodeToString(nonce),
		base64.StdEncoding.EncodeToString(ciphertext),
		nil
}

func (e *Encryptor) Decrypt(nonceB64 string, ciphertextB64 string) ([]byte, error) {
	nonce, err := base64.StdEncoding.DecodeString(nonceB64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode nonce: %w", err)
	}

	if len(nonce) != e.aead.NonceSize() {
		return nil, fmt.Errorf("invalid nonce length: expected %d, got %d", e.aead.NonceSize(), len(nonce))
	}

	ciphertext, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode ciphertext: %w", err)
	}

	plaintext, err := e.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt: %w", err)
	}

	return plaintext, nil
}

func PublicKeyToBase64(pubKey [32]byte) string {
	return base64.StdEncoding.EncodeToString(pubKey[:])
}

func PublicKeyFromBase64(s string) ([32]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return [32]byte{}, fmt.Errorf("failed to decode public key: %w", err)
	}

	if len(decoded) != 32 {
		return [32]byte{}, fmt.Errorf("invalid public key length: expected 32, got %d", len(decoded))
	}

	var pubKey [32]byte
	copy(pubKey[:], decoded)
	return pubKey, nil
}
