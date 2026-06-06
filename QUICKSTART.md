# Secure LAN Chat v4 快速参考

这是当前 v4 版本的快速参考。完整说明见 `README.md`，普通测试者说明见 `README_USER.md`，测试流程见 `TESTING.md`。

## 构建

Windows 发布构建：

```powershell
.\scripts\build_windows.ps1
```

构建完成后，产物位于 `dist/`：

- `secure-lan-chat-gui.exe`
- `secure-lan-chat-cli.exe`
- `README_USER.md`
- `TESTING.md`
- `RELEASE_NOTES.md`
- `QUICK_START.bat`
- `START_SERVER_CLI.bat`
- `START_CLIENT_CLI.bat`

## GUI 快速运行

普通测试者推荐使用 GUI：

```powershell
.\dist\secure-lan-chat-gui.exe
```

基本流程：

1. Identity 区域输入 `Username` 和本地身份密码。
2. `Identity Path` 可留空，表示使用默认 `~/.secure-lan-chat/identity.json`。
3. `Known Hosts Path` 可留空，表示使用默认 `~/.secure-lan-chat/known_hosts.json`。
4. 点击 `Unlock/Create Identity`。
5. Server 端选择 `Server`，端口默认 `9000`，点击 `Start`。
6. Client 端选择 `Client`，填写 peer IP 和端口，点击 `Start`。
7. 首次连接时核对 authentication code，确认一致后点击 `Trust`。
8. 在 Chat 区域发送消息。

## CLI 快速运行

高级用户或脚本测试可以使用 CLI。

Server：

```powershell
.\dist\secure-lan-chat-cli.exe --mode server --addr :9000 --user alice
```

Client：

```powershell
.\dist\secure-lan-chat-cli.exe --mode client --addr 127.0.0.1:9000 --user bob
```

本机双用户隔离测试：

```powershell
.\dist\secure-lan-chat-cli.exe --mode server --addr 127.0.0.1:9000 --user alice --identity .\testdata\alice_identity.json --known-hosts .\testdata\alice_known_hosts.json
.\dist\secure-lan-chat-cli.exe --mode client --addr 127.0.0.1:9000 --user bob --identity .\testdata\bob_identity.json --known-hosts .\testdata\bob_known_hosts.json
```

开发模式：

```powershell
go run ./cmd/secure-lan-chat --mode server --addr :9000 --user alice
go run ./cmd/secure-lan-chat --mode client --addr 127.0.0.1:9000 --user bob
go run ./cmd/secure-lan-chat-gui
```

## 首次连接认证

首次连接陌生用户时，程序会显示或弹出：

```text
New peer identity detected.
Peer username: bob
Peer fingerprint: xxxx:xxxx:...
Authentication code: 1234-5678-9012
```

必须通过可信渠道和对方核对 authentication code。双方显示完全一致后，CLI 输入 `yes`，GUI 点击 `Trust`。不核对就信任时，首次连接仍可能受到 MITM 攻击。

## 当前核心结构

- `cmd/secure-lan-chat/main.go`：CLI 入口。
- `cmd/secure-lan-chat-gui/main.go`：Fyne GUI 入口。
- `internal/appcore/appcore.go`：CLI 和 GUI 共用业务核心。
- `internal/identity`：Ed25519 身份、v3 加密 identity、known_hosts。
- `internal/crypto`：X25519、HKDF-SHA256、ChaCha20-Poly1305。
- `internal/protocol`：JSON 协议消息和 authentication code。
- `internal/session`：会话加密和 seq 重放防护。
- `internal/transport`：length-prefixed JSON framing。

## 安全提醒

- `identity.json` 是加密身份文件，v3/v4 不保存明文 `privateKey` 字段。
- 同一台电脑模拟两个用户时，必须使用不同的 identity 和 known_hosts 文件。
- `identity.json.bak` 如果存在，可能是旧版明文身份备份，测试确认后应删除或妥善保存。
- 用户名不是安全身份，Ed25519 public key/fingerprint 才是安全身份。
- 本项目仍是教学/测试原型，不适合生产环境或真实敏感通信。
