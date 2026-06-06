package appcore

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"secure-lan-chat/internal/crypto"
	"secure-lan-chat/internal/identity"
	"secure-lan-chat/internal/protocol"
	"secure-lan-chat/internal/session"
	"secure-lan-chat/internal/transport"
)

type PeerAuthInfo struct {
	Username           string
	Fingerprint        string
	PublicKey          string
	AuthenticationCode string
}

type IdentityInfo struct {
	Username    string
	Fingerprint string
	PublicKey   string
}

type Callbacks struct {
	OnStatus           func(message string)
	OnError            func(err error)
	OnMessageReceived  func(peer string, text string)
	OnPeerAuthRequired func(info PeerAuthInfo) bool
	OnPeerTrusted      func(info PeerAuthInfo)
	OnIdentityChanged  func(info IdentityInfo)
	OnConnected        func(peer IdentityInfo)
}

type Config struct {
	KnownHostsPath string
}

type ClientApp struct {
	mu        sync.Mutex
	callbacks Callbacks
	config    Config

	localIdentity *identity.Identity
	knownHosts    *identity.KnownHosts

	listener net.Listener
	rawConn  net.Conn
	conn     *transport.Conn
	session  *session.Session
	peer     *identity.Identity

	started   bool
	connected bool
}

func New(callbacks Callbacks) *ClientApp {
	return NewWithConfig(Config{}, callbacks)
}

func NewWithConfig(config Config, callbacks Callbacks) *ClientApp {
	return &ClientApp{
		callbacks: callbacks,
		config:    config,
	}
}

func (a *ClientApp) LoadIdentity(username string, identityPath string, passphrase []byte) error {
	localID, err := identity.LoadOrCreateWithPassphrase(username, identityPath, passphrase)
	if err != nil {
		return err
	}
	return a.setIdentity(localID)
}

func (a *ClientApp) LoadIdentityInteractive(username string, identityPath string) error {
	localID, err := identity.LoadOrCreate(username, identityPath)
	if err != nil {
		return err
	}
	return a.setIdentity(localID)
}

func (a *ClientApp) setIdentity(localID *identity.Identity) error {
	knownHosts, err := identity.LoadKnownHosts(a.config.KnownHostsPath)
	if err != nil {
		return err
	}

	a.mu.Lock()
	a.localIdentity = localID
	a.knownHosts = knownHosts
	a.mu.Unlock()

	info := IdentityInfo{
		Username:    localID.Username,
		Fingerprint: localID.GetFingerprint(),
		PublicKey:   localID.PublicKey,
	}
	a.emitIdentityChanged(info)
	a.emitStatus(fmt.Sprintf("Local identity: %s, fingerprint: %s", info.Username, info.Fingerprint))
	return nil
}

func (a *ClientApp) StartServer(addr string) error {
	localID, knownHosts, err := a.prepareStart()
	if err != nil {
		return err
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		a.clearStarted()
		return fmt.Errorf("failed to listen: %w", err)
	}

	a.mu.Lock()
	a.listener = listener
	a.mu.Unlock()

	a.emitStatus(fmt.Sprintf("Server listening on %s", listener.Addr()))
	go func() {
		rawConn, err := listener.Accept()
		if err != nil {
			a.clearStarted()
			if !isClosedConnError(err) {
				a.emitError(fmt.Errorf("failed to accept connection: %w", err))
			}
			return
		}
		a.emitStatus(fmt.Sprintf("Client connected from %s", rawConn.RemoteAddr()))
		a.runConnection(rawConn, true, localID, knownHosts)
	}()

	return nil
}

func (a *ClientApp) StartClient(addr string) error {
	localID, knownHosts, err := a.prepareStart()
	if err != nil {
		return err
	}

	rawConn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		a.clearStarted()
		return fmt.Errorf("failed to connect: %w", err)
	}

	a.emitStatus(fmt.Sprintf("Connected to %s", rawConn.RemoteAddr()))
	go a.runConnection(rawConn, false, localID, knownHosts)
	return nil
}

func (a *ClientApp) SendMessage(text string) error {
	a.mu.Lock()
	conn := a.conn
	sess := a.session
	connected := a.connected
	a.mu.Unlock()

	if !connected || conn == nil || sess == nil {
		return fmt.Errorf("not connected")
	}

	seq, nonce, ciphertext, err := sess.EncryptMessage([]byte(text))
	if err != nil {
		return fmt.Errorf("encryption error: %w", err)
	}

	encMsg := protocol.EncryptedMessage{
		Type:       string(protocol.Message),
		Seq:        seq,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}

	msgData, err := json.Marshal(encMsg)
	if err != nil {
		return fmt.Errorf("failed to marshal encrypted message: %w", err)
	}
	if err := conn.WriteMessage(msgData); err != nil {
		return fmt.Errorf("send error: %w", err)
	}
	return nil
}

func (a *ClientApp) Disconnect() error {
	a.mu.Lock()
	listener := a.listener
	conn := a.conn
	rawConn := a.rawConn
	a.listener = nil
	a.conn = nil
	a.rawConn = nil
	a.session = nil
	a.peer = nil
	a.started = false
	a.connected = false
	a.mu.Unlock()

	var errs []error
	if listener != nil {
		if err := listener.Close(); err != nil && !isClosedConnError(err) {
			errs = append(errs, err)
		}
	}
	if conn != nil {
		if err := conn.Close(); err != nil && !isClosedConnError(err) {
			errs = append(errs, err)
		}
	} else if rawConn != nil {
		if err := rawConn.Close(); err != nil && !isClosedConnError(err) {
			errs = append(errs, err)
		}
	}

	a.emitStatus("Disconnected")
	return errors.Join(errs...)
}

func (a *ClientApp) IsConnected() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.connected
}

func (a *ClientApp) prepareStart() (*identity.Identity, *identity.KnownHosts, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.localIdentity == nil || a.knownHosts == nil {
		return nil, nil, fmt.Errorf("identity is not loaded")
	}
	if a.started || a.connected {
		return nil, nil, fmt.Errorf("connection already active")
	}

	a.started = true
	return a.localIdentity, a.knownHosts, nil
}

func (a *ClientApp) clearStarted() {
	a.mu.Lock()
	a.started = false
	a.mu.Unlock()
}

func (a *ClientApp) runConnection(rawConn net.Conn, isServer bool, localID *identity.Identity, knownHosts *identity.KnownHosts) {
	tcpConn := transport.NewConn(rawConn)

	a.mu.Lock()
	a.rawConn = rawConn
	a.conn = tcpConn
	a.mu.Unlock()

	peerID, sess, err := a.performHandshake(tcpConn, isServer, localID, knownHosts)
	if err != nil {
		a.emitError(fmt.Errorf("handshake failed: %w", err))
		_ = a.Disconnect()
		return
	}

	a.mu.Lock()
	a.peer = peerID
	a.session = sess
	a.connected = true
	a.started = false
	a.mu.Unlock()

	a.emitStatus("Handshake completed successfully")
	a.emitStatus(fmt.Sprintf("Peer identity: %s, fingerprint: %s", peerID.Username, peerID.GetFingerprint()))
	a.emitConnected(IdentityInfo{
		Username:    peerID.Username,
		Fingerprint: peerID.GetFingerprint(),
		PublicKey:   peerID.PublicKey,
	})
	a.readLoop(tcpConn, sess, peerID.Username)
}

func (a *ClientApp) performHandshake(conn *transport.Conn, isServer bool, localID *identity.Identity, knownHosts *identity.KnownHosts) (*identity.Identity, *session.Session, error) {
	role := "client"
	if isServer {
		role = "server"
	}

	keyPair, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate key pair: %w", err)
	}

	if isServer {
		msg, err := conn.ReadMessage()
		if err != nil {
			return nil, nil, fmt.Errorf("failed to read SYNC_REQ: %w", err)
		}
		msgType, err := protocol.ParseMessage(msg)
		if err != nil {
			return nil, nil, err
		}
		if msgType != protocol.SyncReq {
			return nil, nil, fmt.Errorf("expected SYNC_REQ, got %s", msgType)
		}

		syncResp := protocol.SyncRespMessage{Type: string(protocol.SyncResp)}
		respData, _ := json.Marshal(syncResp)
		if err := conn.WriteMessage(respData); err != nil {
			return nil, nil, fmt.Errorf("failed to write SYNC_RESP: %w", err)
		}
	} else {
		syncReq := protocol.SyncReqMessage{Type: string(protocol.SyncReq)}
		reqData, _ := json.Marshal(syncReq)
		if err := conn.WriteMessage(reqData); err != nil {
			return nil, nil, fmt.Errorf("failed to write SYNC_REQ: %w", err)
		}

		msg, err := conn.ReadMessage()
		if err != nil {
			return nil, nil, fmt.Errorf("failed to read SYNC_RESP: %w", err)
		}
		msgType, err := protocol.ParseMessage(msg)
		if err != nil {
			return nil, nil, err
		}
		if msgType != protocol.SyncResp {
			return nil, nil, fmt.Errorf("expected SYNC_RESP, got %s", msgType)
		}
	}

	ephemeralPubKeyB64 := crypto.PublicKeyToBase64(keyPair.PublicKey)
	signatureData := []byte("v1|" + role + "|" + localID.Username + "|" + localID.PublicKey + "|" + ephemeralPubKeyB64)
	sig, err := localID.Sign(signatureData)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to sign: %w", err)
	}

	pubKeyExchMsg := protocol.PublicKeyExchangeMessage{
		Type:               string(protocol.PublicKeyExchange),
		EphemeralPublicKey: ephemeralPubKeyB64,
		Username:           localID.Username,
		IdentityPublicKey:  localID.PublicKey,
		Signature:          base64.StdEncoding.EncodeToString(sig),
	}
	msgData, _ := json.Marshal(pubKeyExchMsg)
	if err := conn.WriteMessage(msgData); err != nil {
		return nil, nil, fmt.Errorf("failed to send public key: %w", err)
	}

	peerMsg, err := conn.ReadMessage()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to receive peer public key: %w", err)
	}
	peerExchMsg, err := protocol.ParsePublicKeyExchangeMessage(peerMsg)
	if err != nil {
		return nil, nil, err
	}

	peerIdentity, err := identity.NewIdentityFromBase64(peerExchMsg.Username, peerExchMsg.IdentityPublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create peer identity: %w", err)
	}

	peerRole := "server"
	if isServer {
		peerRole = "client"
	}
	peerSignatureData := []byte("v1|" + peerRole + "|" + peerExchMsg.Username + "|" + peerExchMsg.IdentityPublicKey + "|" + peerExchMsg.EphemeralPublicKey)
	peerSig, err := base64.StdEncoding.DecodeString(peerExchMsg.Signature)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode peer signature: %w", err)
	}
	if !peerIdentity.Verify(peerSignatureData, peerSig) {
		return nil, nil, fmt.Errorf("peer signature verification failed: possible MITM attack")
	}

	authInfo := buildPeerAuthInfo(isServer, localID, peerIdentity, peerExchMsg, ephemeralPubKeyB64)
	trusted, err := knownHosts.Verify(authInfo.Username, authInfo.Fingerprint, authInfo.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	if !trusted {
		if a.callbacks.OnPeerAuthRequired == nil || !a.callbacks.OnPeerAuthRequired(authInfo) {
			return nil, nil, fmt.Errorf("peer identity not trusted")
		}
		if err := knownHosts.Add(authInfo.Username, authInfo.Fingerprint, authInfo.PublicKey, time.Now().UTC().Format(time.RFC3339)); err != nil {
			return nil, nil, fmt.Errorf("failed to save known_hosts: %w", err)
		}
		a.emitPeerTrusted(authInfo)
	}

	peerPubKey, err := crypto.PublicKeyFromBase64(peerExchMsg.EphemeralPublicKey)
	if err != nil {
		return nil, nil, err
	}

	sharedSecret, err := crypto.ComputeSharedSecret(keyPair.PrivateKey, peerPubKey)
	if err != nil {
		return nil, nil, err
	}
	sessionKey, err := crypto.DeriveSessionKey(sharedSecret)
	if err != nil {
		return nil, nil, err
	}

	completeMsg := protocol.HandshakeCompleteMessage{Type: string(protocol.HandshakeComplete)}
	completeData, _ := json.Marshal(completeMsg)
	if err := conn.WriteMessage(completeData); err != nil {
		return nil, nil, fmt.Errorf("failed to send HANDSHAKE_COMPLETE: %w", err)
	}

	peerCompleteMsg, err := conn.ReadMessage()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to receive HANDSHAKE_COMPLETE: %w", err)
	}
	msgType, err := protocol.ParseMessage(peerCompleteMsg)
	if err != nil {
		return nil, nil, err
	}
	if msgType != protocol.HandshakeComplete {
		return nil, nil, fmt.Errorf("expected HANDSHAKE_COMPLETE, got %s", msgType)
	}

	sess, err := session.NewSession(sessionKey)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create session: %w", err)
	}
	return peerIdentity, sess, nil
}

func buildPeerAuthInfo(isServer bool, localID *identity.Identity, peerID *identity.Identity, peerExchMsg *protocol.PublicKeyExchangeMessage, localEphemeralPubKeyB64 string) PeerAuthInfo {
	var clientUsername, serverUsername, clientIdentityKey, serverIdentityKey, clientEphemeralKey, serverEphemeralKey string
	if isServer {
		clientUsername = peerExchMsg.Username
		serverUsername = localID.Username
		clientIdentityKey = peerExchMsg.IdentityPublicKey
		serverIdentityKey = localID.PublicKey
		clientEphemeralKey = peerExchMsg.EphemeralPublicKey
		serverEphemeralKey = localEphemeralPubKeyB64
	} else {
		clientUsername = localID.Username
		serverUsername = peerExchMsg.Username
		clientIdentityKey = localID.PublicKey
		serverIdentityKey = peerExchMsg.IdentityPublicKey
		clientEphemeralKey = localEphemeralPubKeyB64
		serverEphemeralKey = peerExchMsg.EphemeralPublicKey
	}

	return PeerAuthInfo{
		Username:    peerExchMsg.Username,
		Fingerprint: peerID.GetFingerprint(),
		PublicKey:   peerExchMsg.IdentityPublicKey,
		AuthenticationCode: protocol.ComputeAuthenticationCode(
			protocol.AuthenticationProtocolVersion,
			clientUsername,
			serverUsername,
			clientIdentityKey,
			serverIdentityKey,
			clientEphemeralKey,
			serverEphemeralKey,
		),
	}
}

func (a *ClientApp) readLoop(conn *transport.Conn, sess *session.Session, peer string) {
	for {
		msg, err := conn.ReadMessage()
		if err != nil {
			if !isClosedConnError(err) {
				a.emitError(err)
			}
			_ = a.Disconnect()
			return
		}

		encMsg, err := protocol.ParseEncryptedMessage(msg)
		if err != nil {
			a.emitError(err)
			_ = a.Disconnect()
			return
		}

		plaintext, err := sess.DecryptMessage(encMsg.Seq, encMsg.Nonce, encMsg.Ciphertext)
		if err != nil {
			a.emitError(err)
			_ = a.Disconnect()
			return
		}

		if a.callbacks.OnMessageReceived != nil {
			a.callbacks.OnMessageReceived(peer, string(plaintext))
		}
	}
}

func (a *ClientApp) emitStatus(message string) {
	if a.callbacks.OnStatus != nil {
		a.callbacks.OnStatus(message)
	}
}

func (a *ClientApp) emitError(err error) {
	if a.callbacks.OnError != nil {
		a.callbacks.OnError(err)
	}
}

func (a *ClientApp) emitPeerTrusted(info PeerAuthInfo) {
	if a.callbacks.OnPeerTrusted != nil {
		a.callbacks.OnPeerTrusted(info)
	}
}

func (a *ClientApp) emitIdentityChanged(info IdentityInfo) {
	if a.callbacks.OnIdentityChanged != nil {
		a.callbacks.OnIdentityChanged(info)
	}
}

func (a *ClientApp) emitConnected(info IdentityInfo) {
	if a.callbacks.OnConnected != nil {
		a.callbacks.OnConnected(info)
	}
}

func isClosedConnError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
		return true
	}
	text := err.Error()
	return strings.Contains(text, "use of closed network connection") ||
		strings.Contains(text, "An existing connection was forcibly closed") ||
		strings.Contains(text, "failed to read message length: EOF")
}
