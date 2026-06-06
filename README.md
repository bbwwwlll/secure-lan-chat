# Secure LAN Chat

## 项目简介

Secure LAN Chat 是一个 Go CLI 局域网端到端加密聊天教学原型，用于展示点对点通信、会话密钥协商、本地身份和首次连接认证的基本实现方式。

本项目仅用于教学、演示和本地测试，不适合生产环境或传输真实敏感数据。

## v4 当前状态

已实现的主要能力：

- CLI 方式运行 server/client 点对点聊天
- Fyne 桌面 GUI 原型，保留同一套 server/client 聊天能力
- X25519 临时会话密钥协商
- HKDF-SHA256 派生 32 字节会话密钥
- ChaCha20-Poly1305 消息认证加密
- length-prefixed JSON framing
- 基于递增 `seq` 的基础重放防护
- Ed25519 握手签名验证
- `known_hosts.json` 保存已信任远端身份
- v3 加密 `identity.json`，不再保存明文 `privateKey`
- Argon2id 从本地身份口令派生加密密钥
- XChaCha20-Poly1305 加密 Ed25519 private key
- 旧版明文身份自动迁移到 v3，并备份旧文件为 `identity.json.bak`
- 首次连接陌生用户时显示 fingerprint 和 authentication code，必须手动确认后才写入 `known_hosts.json`

v4 GUI 只是新增界面入口，安全机制仍然来自 v3。CLI 和 GUI 共用 `internal/appcore`，并复用现有 `identity`、`crypto`、`protocol`、`session`、`transport` 逻辑。

## 不支持的功能

- GUI
- 群聊
- 文件传输
- 中央账号系统
- TLS/PKI 证书体系
- 中央化身份管理或多租户服务
- 匿名通信、隐蔽通信、反取证或规避监管功能

## 安全机制

聊天协议的安全机制包括：

1. 双方先进行握手并交换用户名、Ed25519 身份公钥和 X25519 临时公钥。
2. 握手消息使用 Ed25519 签名验证身份公钥持有者。
3. 双方使用 X25519 计算共享密钥。
4. 通过 HKDF-SHA256 从共享密钥派生会话密钥。
5. 使用 ChaCha20-Poly1305 对聊天消息进行认证加密。
6. 通过递增 `seq` 序号提供基础重放防护。
7. 首次见到陌生身份时显示 authentication code，用户必须通过可信渠道与对方核对。
8. 用户确认后才把对方 username、public key 和 fingerprint 写入 `known_hosts.json`。
9. 后续连接同一 username 时，如果 public key 或 fingerprint 变化，程序默认拒绝连接。

用户名不是安全身份。用户名只是本地显示和 `known_hosts.json` 索引，真正的安全身份是 Ed25519 public key 及其 fingerprint。

## 快速运行

CLI 开发/测试模式：

```bash
go run ./cmd/secure-lan-chat --mode server --addr :9000 --user alice
go run ./cmd/secure-lan-chat --mode client --addr 127.0.0.1:9000 --user bob
```

GUI 开发/测试模式：

```bash
go run ./cmd/secure-lan-chat-gui
```

Windows 可执行文件示例：

```powershell
.\secure-lan-chat-gui.exe

.\secure-lan-chat-cli.exe --mode server --addr :9000 --user alice
.\secure-lan-chat-cli.exe --mode client --addr 192.168.1.10:9000 --user bob
```

首次运行会提示设置本地身份密码。以后每次运行同一身份都需要输入该密码解锁 `identity.json`。

## GUI 原型

GUI 窗口标题为 `Secure LAN Chat`，包含四个区域：

- Identity：输入 username、identity path、known hosts path、passphrase，并解锁或创建本地身份。
- Connection：选择 Server 或 Client，填写端口/IP，启动或断开连接。
- Security Authentication：显示 peer username、fingerprint、authentication code 和 trust 状态。
- Chat：显示收发消息，输入消息后按 Enter 或点击 Send 发送。

首次连接陌生用户时，GUI 会弹出确认窗口。必须和对方核对 authentication code 后点击 Trust；点击 Cancel 会拒绝连接。

## 配置文件

默认目录为 `~/.secure-lan-chat/`。

- `identity.json`
  - 保存本地长期 Ed25519 身份。
  - v3 格式加密保存 private key，不包含明文 `privateKey` 字段。
  - 主要字段包括 `version`、`username`、`publicKey`、`encryptedPrivateKey`、`kdf`、`aead`、`createdAt`。

- `identity.json.bak`
  - 从旧版明文身份迁移时自动生成。
  - 备份可能包含旧版明文 `privateKey`，用户应在确认迁移成功后删除或妥善保存。

- `known_hosts.json`
  - 保存已经手动信任的远端身份。
  - 字段包括 `username`、`fingerprint`、`publicKey`、`firstSeen`。

CLI 可用 `--identity` 指定身份文件，用 `--known-hosts` 指定 known_hosts 文件。GUI 的 Identity 区域也提供 `Identity Path` 和 `Known Hosts Path` 输入框。两者留空时使用默认目录 `~/.secure-lan-chat/`。

同一台电脑模拟两个用户时，必须给两个用户使用不同的 identity 和 known_hosts 文件，避免测试残留状态互相污染。

## v3 identity.json 格式

示例：

```json
{
  "version": 3,
  "username": "alice",
  "publicKey": "base64-ed25519-public-key",
  "encryptedPrivateKey": "base64-xchacha20-poly1305-ciphertext",
  "kdf": {
    "name": "argon2id",
    "salt": "base64-salt",
    "time": 3,
    "memoryKiB": 65536,
    "threads": 4,
    "keyLen": 32
  },
  "aead": {
    "name": "xchacha20-poly1305",
    "nonce": "base64-24-byte-nonce"
  },
  "createdAt": "2026-06-06T12:00:00Z"
}
```

新版文件不得包含 `privateKey` 字段。

## 首次连接认证

第一次连接陌生用户时，程序会显示：

```text
New peer identity detected.
Peer username: bob
Peer fingerprint: xxxx:xxxx:...
Authentication code: 1234-5678-9012

Verify this code with the peer through a trusted channel.
Type yes to trust this identity:
```

必须通过可信渠道和对方核对 authentication code。只有输入 `yes` 才会信任该身份并写入 `known_hosts.json`。

如果不核对 authentication code，首次连接仍可能受到中间人攻击。v3 不使用中央账号服务器、TLS/PKI 或证书机构，因此首次认证由用户手动完成。

## 安全限制

- 本项目是教学原型，不适合真实敏感通信。
- v3 已加密保存私钥，但本地身份密码强度仍由用户负责。
- 如果从旧版迁移，`identity.json.bak` 可能包含明文私钥，应妥善处理。
- 不提供自动证书撤销、密钥轮换、多设备同步或完整审计。
- 只适用于受控局域网和测试场景，不应直接用于互联网环境。

## 测试

```bash
go test ./...
```

更多手工测试流程见 `TESTING.md`。

Windows 发布构建：

```powershell
.\scripts\build_windows.ps1
```

构建产物位于 `dist/`，包含 CLI、GUI、用户文档和 release notes，不包含源码。

## 本机双用户测试

Server / Alice：

```powershell
.\secure-lan-chat-cli.exe --mode server --addr 127.0.0.1:9000 --user alice --identity .\testdata\alice_identity.json --known-hosts .\testdata\alice_known_hosts.json
```

Client / Bob：

```powershell
.\secure-lan-chat-cli.exe --mode client --addr 127.0.0.1:9000 --user bob --identity .\testdata\bob_identity.json --known-hosts .\testdata\bob_known_hosts.json
```

如果在真实环境看到 `WARNING: REMOTE IDENTITY HAS CHANGED`，应停止连接并核实对方身份是否变化或是否存在 MITM 风险。如果在本机测试环境看到该警告，常见原因是复用了旧 `known_hosts` 或重新生成了测试 identity，可清理测试文件或使用独立 `--known-hosts` 路径。

## 许可证

MIT
