// Package transport 提供 TCP 连接的读写封装，包括 length-prefixed framing
package transport

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

// Conn 封装 TCP 连接，提供 length-prefixed 消息读写
type Conn struct {
	conn net.Conn
}

// NewConn 从 net.Conn 创建 transport.Conn
func NewConn(conn net.Conn) *Conn {
	return &Conn{conn: conn}
}

// ReadMessage 读取一条 length-prefixed 消息
// 格式：[4 字节大端长度][JSON payload]
func (c *Conn) ReadMessage() ([]byte, error) {
	// 先读 4 字节长度前缀
	lengthBuf := make([]byte, 4)
	if _, err := io.ReadFull(c.conn, lengthBuf); err != nil {
		return nil, fmt.Errorf("failed to read message length: %w", err)
	}

	length := binary.BigEndian.Uint32(lengthBuf)

	// 检查合理的消息大小（最多 10MB）
	if length > 10*1024*1024 {
		return nil, fmt.Errorf("message size too large: %d bytes", length)
	}

	// 读取消息体
	payload := make([]byte, length)
	if _, err := io.ReadFull(c.conn, payload); err != nil {
		return nil, fmt.Errorf("failed to read message payload: %w", err)
	}

	return payload, nil
}

// WriteMessage 写入一条 length-prefixed 消息
func (c *Conn) WriteMessage(payload []byte) error {
	lengthBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(lengthBuf, uint32(len(payload)))

	// 先写长度前缀，再写消息体
	if _, err := c.conn.Write(lengthBuf); err != nil {
		return fmt.Errorf("failed to write message length: %w", err)
	}

	if _, err := c.conn.Write(payload); err != nil {
		return fmt.Errorf("failed to write message payload: %w", err)
	}

	return nil
}

// Close 关闭连接
func (c *Conn) Close() error {
	return c.conn.Close()
}

// LocalAddr 返回本地地址
func (c *Conn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

// RemoteAddr 返回远程地址
func (c *Conn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}
