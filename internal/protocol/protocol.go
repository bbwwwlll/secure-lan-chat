// Package protocol 定义握手协议和消息格式
package protocol

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
)

// MessageType 定义协议消息类型
type MessageType string

const (
	SyncReq           MessageType = "SYNC_REQ"
	SyncResp          MessageType = "SYNC_RESP"
	PublicKeyExchange MessageType = "PUBLIC_KEY_EXCHANGE"
	HandshakeComplete MessageType = "HANDSHAKE_COMPLETE"
	Message           MessageType = "MESSAGE"
)

const AuthenticationProtocolVersion = "v3"

// ProtocolMessage 是所有协议消息的基类
type ProtocolMessage struct {
	Type string `json:"type"`
}

// SyncReqMessage 握手初始化消息
type SyncReqMessage struct {
	Type string `json:"type"`
}

// SyncRespMessage 握手响应消息
type SyncRespMessage struct {
	Type string `json:"type"`
}

// PublicKeyExchangeMessage 公钥交换消息（扩展支持身份认证）
type PublicKeyExchangeMessage struct {
	Type               string `json:"type"`
	EphemeralPublicKey string `json:"ephemeralPublicKey"` // X25519 临时公钥（base64）
	Username           string `json:"username"`           // 用户名
	IdentityPublicKey  string `json:"identityPublicKey"`  // Ed25519 身份公钥（base64）
	Signature          string `json:"signature"`          // Ed25519 签名（base64）
}

// HandshakeCompleteMessage 握手完成消息
type HandshakeCompleteMessage struct {
	Type string `json:"type"`
}

// EncryptedMessage 加密消息格式
type EncryptedMessage struct {
	Type       string `json:"type"`
	Seq        uint64 `json:"seq"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// ParseMessage 解析 JSON 消息，返回消息类型
func ParseMessage(data []byte) (MessageType, error) {
	var msg ProtocolMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		return "", fmt.Errorf("failed to parse message: %w", err)
	}
	return MessageType(msg.Type), nil
}

// ParseSyncReqMessage 解析 SYNC_REQ 消息
func ParseSyncReqMessage(data []byte) (*SyncReqMessage, error) {
	var msg SyncReqMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		return nil, fmt.Errorf("failed to parse SYNC_REQ: %w", err)
	}
	return &msg, nil
}

// ParseSyncRespMessage 解析 SYNC_RESP 消息
func ParseSyncRespMessage(data []byte) (*SyncRespMessage, error) {
	var msg SyncRespMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		return nil, fmt.Errorf("failed to parse SYNC_RESP: %w", err)
	}
	return &msg, nil
}

// ParsePublicKeyExchangeMessage 解析公钥交换消息
func ParsePublicKeyExchangeMessage(data []byte) (*PublicKeyExchangeMessage, error) {
	var msg PublicKeyExchangeMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		return nil, fmt.Errorf("failed to parse PUBLIC_KEY_EXCHANGE: %w", err)
	}
	return &msg, nil
}

// ParseHandshakeCompleteMessage 解析握手完成消息
func ParseHandshakeCompleteMessage(data []byte) (*HandshakeCompleteMessage, error) {
	var msg HandshakeCompleteMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		return nil, fmt.Errorf("failed to parse HANDSHAKE_COMPLETE: %w", err)
	}
	return &msg, nil
}

// ParseEncryptedMessage 解析加密消息
func ParseEncryptedMessage(data []byte) (*EncryptedMessage, error) {
	var msg EncryptedMessage
	if err := json.Unmarshal(data, &msg); err != nil {
		return nil, fmt.Errorf("failed to parse MESSAGE: %w", err)
	}
	return &msg, nil
}

// MarshalMessage 将消息编码为 JSON 字节
func MarshalMessage(msg interface{}) ([]byte, error) {
	return json.Marshal(msg)
}

// ComputeAuthenticationCode 生成用于首次验证的短认证码。
func ComputeAuthenticationCode(protocolVersion, clientUsername, serverUsername, clientIdentityPublicKey, serverIdentityPublicKey, clientEphemeralPublicKey, serverEphemeralPublicKey string) string {
	text := protocolVersion + "|" + clientUsername + "|" + serverUsername + "|" + clientIdentityPublicKey + "|" + serverIdentityPublicKey + "|" + clientEphemeralPublicKey + "|" + serverEphemeralPublicKey
	digest := sha256.Sum256([]byte(text))
	number := binary.BigEndian.Uint64(digest[:8]) % 1000000000000
	return fmt.Sprintf("%04d-%04d-%04d", number/10000000000, (number/100000)%10000, number%10000)
}
