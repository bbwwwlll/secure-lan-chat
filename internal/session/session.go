// Package session 管理加密会话状态，包括 seq 序号、加密/解密操作
package session

import (
	"fmt"
	"secure-lan-chat/internal/crypto"
	"sync"
)

// Session 代表一个加密会话
type Session struct {
	encryptor *crypto.Encryptor
	seqOut    uint64 // 发送序号
	seqIn     uint64 // 接收序号
	mu        sync.Mutex
}

// NewSession 创建新会话，使用给定的会话密钥
func NewSession(sessionKey []byte) (*Session, error) {
	enc, err := crypto.NewEncryptor(sessionKey)
	if err != nil {
		return nil, err
	}

	return &Session{
		encryptor: enc,
		seqOut:    0,
		seqIn:     0,
	}, nil
}

// EncryptMessage 加密消息，返回 seq、nonce、密文（后两者为 base64）
func (s *Session) EncryptMessage(plaintext []byte) (seq uint64, nonceB64 string, ciphertextB64 string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	nonceB64, ciphertextB64, err = s.encryptor.Encrypt(plaintext)
	if err != nil {
		return 0, "", "", err
	}

	seq = s.seqOut
	s.seqOut++

	return seq, nonceB64, ciphertextB64, nil
}

// DecryptMessage 解密消息，验证 seq 序号（防重放）
func (s *Session) DecryptMessage(seq uint64, nonceB64 string, ciphertextB64 string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// 基础重放防护：检查 seq 是否与预期一致
	if seq != s.seqIn {
		return nil, fmt.Errorf("invalid seq: expected %d, got %d (possible replay attack)", s.seqIn, seq)
	}

	plaintext, err := s.encryptor.Decrypt(nonceB64, ciphertextB64)
	if err != nil {
		return nil, err
	}

	s.seqIn++

	return plaintext, nil
}

// GetOutSeq 获取当前发送序号
func (s *Session) GetOutSeq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seqOut
}

// GetInSeq 获取当前接收序号
func (s *Session) GetInSeq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seqIn
}
