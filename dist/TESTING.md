# TESTING.md 测试与排查指南

本文面向开发者和测试人员，覆盖自动化测试、CLI 测试、GUI 测试、本机双终端测试和局域网测试。

## 自动化测试

运行：

```bash
go test ./...
```

当前单元测试应覆盖：

- Argon2id + XChaCha20-Poly1305 加密后可正确解密。
- 错误密码解密失败。
- 新版 `identity.json` 不包含 `privateKey` 字段。
- 旧版明文 identity 可迁移到 version 3。
- fingerprint 计算稳定。
- authentication code 在 client/server 两端输入相同 transcript 时结果一致。
- `known_hosts` 首次未知、已知一致、已知不一致三种情况。

## CLI 测试用例

### 1. 首次运行生成加密 identity.json

```powershell
.\secure-lan-chat-cli.exe --mode server --addr :9000 --user alice --identity .\tmp-alice-identity.json
```

期望：

- 显示 `Creating new local identity for user: alice`
- 提示设置和确认本地身份密码
- 生成的 identity 文件为 version 3
- 文件包含 `encryptedPrivateKey`、`kdf`、`aead`

### 2. identity.json 不包含明文 privateKey

```powershell
Select-String -Path .\tmp-alice-identity.json -Pattern '"privateKey"'
```

期望无匹配结果。

### 3. 密码错误时无法解锁身份

```powershell
.\secure-lan-chat-cli.exe --mode server --addr :9000 --user alice --identity .\tmp-alice-identity.json
```

输入错误密码后期望输出：

```text
Failed to unlock identity: invalid passphrase or corrupted identity file
```

### 4. 旧版明文 identity 自动迁移为 version 3

准备旧版格式：

```json
{
  "username": "alice",
  "publicKey": "base64-ed25519-public-key",
  "privateKey": "base64-ed25519-private-key",
  "createdAt": "2026-06-06T12:00:00Z"
}
```

运行程序并设置本地身份密码。

期望：

- 原文件被迁移为 version 3
- 新文件不包含 `privateKey`
- 生成 `identity.json.bak`
- `identity.json.bak` 保留旧版文件内容，可能包含明文私钥，测试后应删除或妥善保存

### 5. 首次连接陌生用户需要输入 yes

两个终端分别运行：

```powershell
.\secure-lan-chat-cli.exe --mode server --addr 127.0.0.1:9000 --user alice --identity .\testdata\alice_identity.json --known-hosts .\testdata\alice_known_hosts.json
.\secure-lan-chat-cli.exe --mode client --addr 127.0.0.1:9000 --user bob --identity .\testdata\bob_identity.json --known-hosts .\testdata\bob_known_hosts.json
```

首次互连时双方应看到：

```text
New peer identity detected.
Peer username: ...
Peer fingerprint: ...
Authentication code: 1234-5678-9012

Verify this code with the peer through a trusted channel.
Type yes to trust this identity:
```

双方 authentication code 必须完全一致。核对一致后输入 `yes`。

### 6. 用户拒绝信任时连接中断

首次连接提示处输入除 `yes` 外的内容，例如 `no`。

期望：

- 程序拒绝连接
- 不写入该 peer 的 `known_hosts.json`
- 聊天不会开始

### 7. 第二次连接同一身份自动通过

首次连接输入 `yes` 后，退出并再次连接同一双方身份。

期望：

- 不再显示陌生身份确认提示
- public key/fingerprint 一致时自动通过
- 直接完成握手并进入聊天

### 8. 同 username 更换 identity 后触发 fingerprint mismatch

删除或替换某一端的 `identity.json`，保持同一个 `--user` 再连接。

期望另一端拒绝连接并显示：

```text
WARNING: REMOTE IDENTITY HAS CHANGED
This may indicate a man-in-the-middle attack or that the peer regenerated their identity key.
```

程序不应自动覆盖 `known_hosts.json`。

真实环境中该警告可能表示对方身份密钥变化或 MITM 风险，应停止连接并核实。本机测试环境中，该警告也可能来自复用了旧 known_hosts 或重新生成了测试 identity；应清理 `testdata` 中的测试状态，或为每个模拟用户指定独立 `--known-hosts`。

### 9. 双方显示的 authentication code 一致

清空双方测试用的 `known_hosts.json` 后重新连接。

期望：

- server 端和 client 端显示同一个 12 位数字认证码
- 格式类似 `1234-5678-9012`
- 只有双方核对一致后才输入 `yes`

## GUI 测试用例

### 1. GUI 创建身份

运行：

```powershell
.\secure-lan-chat-gui.exe
```

在 Identity 区域输入 username、passphrase，Identity Path 和 Known Hosts Path 可留空，然后点击 `Unlock/Create Identity`。

期望：

- Local fingerprint 显示本地身份指纹。
- Status 显示 identity 已加载。
- 默认路径或指定路径生成 version 3 `identity.json`。
- `identity.json` 不包含明文 `privateKey` 字段。
- 本机双用户测试时，两个 GUI 实例应填写不同的 Known Hosts Path。

### 2. GUI 解锁身份

关闭 GUI 后重新打开，输入相同 username 和 passphrase，点击 `Unlock/Create Identity`。

期望：

- 正确密码可以解锁。
- 错误密码显示 `Failed to unlock identity: invalid passphrase or corrupted identity file`。
- 错误密码不会启动连接。

### 3. GUI server/client 本机测试

打开两个 GUI 实例：

- 实例 A：username `alice`，Identity Path 填 `.\testdata\alice_identity.json`，Known Hosts Path 填 `.\testdata\alice_known_hosts.json`，Mode 选择 `Server`，listen port `9000`，点击 Start。
- 实例 B：username `bob`，Identity Path 填 `.\testdata\bob_identity.json`，Known Hosts Path 填 `.\testdata\bob_known_hosts.json`，Mode 选择 `Client`，peer IP `127.0.0.1`，peer port `9000`，点击 Start。

期望：

- 首次连接双方弹出认证确认窗口。
- 双方 authentication code 完全一致。
- 双方点击 Trust 后进入 Connected 状态。
- 发送消息后本地显示 `[me] message`，对方显示 `[peer] message`。

### 4. GUI 两台电脑局域网测试

电脑 A 运行 GUI server，监听 `9000`。

电脑 B 运行 GUI client，peer IP 填写电脑 A 的局域网 IPv4 地址，端口 `9000`。

期望：

- 防火墙允许后可以连接。
- 首次认证弹窗显示的 authentication code 一致。
- Trust 后可以双向聊天。

### 5. GUI 首次认证弹窗测试

清空测试用 `known_hosts.json` 或使用新的测试用户身份后重新连接。

期望弹窗显示：

```text
New peer identity detected.
Peer username: ...
Peer fingerprint: ...
Authentication code: ...
Verify this code with the peer through a trusted channel.
Trust this identity?
```

点击 `Trust` 才继续；点击 `Cancel` 应拒绝连接并断开。

### 6. GUI 指纹变化拒绝测试

在一端保持同一个 username，但删除或替换该端 `identity.json`，让它生成新身份。另一端保留旧 `known_hosts.json` 后重新连接。

期望：

- GUI 显示错误。
- 错误包含 `WARNING: REMOTE IDENTITY HAS CHANGED`。
- 程序不自动覆盖 `known_hosts.json`。
- 用户需要确认对方确实换身份后，才可手动删除旧 known_hosts 记录并重新认证。

## 本机双终端开发测试

终端 A：

```bash
go run ./cmd/secure-lan-chat --mode server --addr :9000 --user alice
```

终端 B：

```bash
go run ./cmd/secure-lan-chat --mode client --addr 127.0.0.1:9000 --user bob
```

检查：

- 身份文件能创建并解锁。
- 首次连接需要手动确认 authentication code。
- 握手成功后能双向发送消息。
- 输入 `/quit` 能退出。

## 局域网两台电脑测试

Server 机器：

```bash
go run ./cmd/secure-lan-chat --mode server --addr :9000 --user alice
```

Client 机器：

```bash
go run ./cmd/secure-lan-chat --mode client --addr SERVER_IP:9000 --user bob
```

检查：

- 两台机器在同一子网。
- 防火墙允许访问对应端口。
- 首次连接时双方 authentication code 一致。
- 第二次连接相同身份自动通过。

## 常见错误

### connection refused

原因：server 未启动，或地址/端口错误。

处理：确认 server 正在监听，Windows 可使用：

```powershell
netstat -ano | findstr 9000
```

### i/o timeout

原因：网络不可达或对端无响应。

处理：检查 IP、端口、路由、防火墙和同一局域网连通性。

### Failed to unlock identity

原因：本地身份密码错误，或 `identity.json` 损坏。

处理：重新输入正确密码。不要随意删除身份文件，删除会生成新身份并导致对方看到 fingerprint mismatch。

### WARNING: REMOTE IDENTITY HAS CHANGED

原因：同一 username 的 public key 或 fingerprint 与 `known_hosts.json` 记录不一致。

处理：默认拒绝连接。只有确认对方确实重新生成身份后，才手动删除对应 known_hosts 记录并重新认证。

### missing --user

原因：未传入 `--user`。

处理：补充 `--user alice` 之类参数。

### port already in use

原因：端口被其他进程占用。

处理：更换端口或终止占用进程。

## 测试记录模板

| 测试环境 | Server IP | Client IP | Server 用户 | Client 用户 | 身份解锁 | 首次认证 | 认证码一致 | 双向通信 | known_hosts | 问题描述 |
| --- | --- | --- | --- | --- | :---: | :---: | :---: | :---: | :---: | --- |
| Windows 本机 CLI | 127.0.0.1 | 127.0.0.1 | alice | bob | 通过 | 通过 | 通过 | 通过 | 写入 | 无 |
| Windows 本机 GUI | 127.0.0.1 | 127.0.0.1 | alice | bob | 通过 | 通过 | 通过 | 通过 | 写入 | 无 |

## CI 注意事项

- 本项目包含网络 IO，CI 中端到端网络测试需要允许本地端口监听。
- `scripts/build_windows.ps1` 会在本地执行 `go test ./...`，测试失败会阻止构建。
