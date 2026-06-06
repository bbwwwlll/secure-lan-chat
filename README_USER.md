# Secure LAN Chat 用户快速指南

这是一个局域网内用于教学和测试的端到端加密聊天命令行程序。

## 重要提示

- 这是教学/测试原型，不适合传输真实敏感信息。
- `identity.json` 是本机加密身份文件，保存长期 Ed25519 身份公钥和加密后的私钥。
- 用户名不是安全身份。真正的安全身份是对方的 Ed25519 public key 和 fingerprint。
- 第一次连接陌生用户时，不要机械输入 `yes`。必须先和对方通过可信渠道核对 authentication code。
- 如果对方身份指纹变化，程序会拒绝连接并显示强警告。

## 第一次运行

启动 server 或 client 时需要传入 `--user`：

```powershell
.\secure-lan-chat-cli.exe --mode server --addr :9000 --user alice
```

如果本机还没有 `identity.json`，程序会创建新身份并提示设置本地身份密码：

```text
Creating new local identity for user: alice
Set local identity passphrase:
Confirm local identity passphrase:
```

该密码只用于保护本机 `identity.json` 中的 Ed25519 private key，不会发送给对方，也没有中央服务器可以找回。

## 以后每次运行

已有 `identity.json` 时，程序会要求输入本地身份密码：

```text
Unlock local identity for user: alice
Passphrase:
```

密码错误或身份文件损坏时会退出：

```text
Failed to unlock identity: invalid passphrase or corrupted identity file
```

## 运行 Windows 可执行文件

普通测试者推荐使用 GUI：

```powershell
.\secure-lan-chat-gui.exe
```

高级用户或需要脚本化测试时可以使用 CLI：

```powershell
.\secure-lan-chat-cli.exe --mode server --addr :9000 --user alice
.\secure-lan-chat-cli.exe --mode client --addr 192.168.1.10:9000 --user bob
```

1. 将 `secure-lan-chat-gui.exe` 和 `secure-lan-chat-cli.exe` 放在某个文件夹，例如 `C:\tools\secure-lan-chat`。
2. 在 PowerShell 或命令提示符中进入该目录。
3. GUI 用户双击或运行 `secure-lan-chat-gui.exe`。
4. CLI 用户启动 Server：

```powershell
.\secure-lan-chat-cli.exe --mode server --addr :9000 --user alice
```

5. CLI 用户在另一台电脑或另一个终端启动 Client，将地址换成 server 的局域网 IP：

```powershell
.\secure-lan-chat-cli.exe --mode client --addr 192.168.1.10:9000 --user bob
```

## GUI 使用说明

GUI 窗口标题为 `Secure LAN Chat`。

1. 在 Identity 区域输入 Username。
2. Identity Path 可以留空，留空表示使用默认 `~/.secure-lan-chat/identity.json`。
3. Known Hosts Path 可以留空，留空表示使用默认 `~/.secure-lan-chat/known_hosts.json`。
4. 输入本地身份密码。
5. 点击 `Unlock/Create Identity`。
6. 在 Connection 区域选择 `Server` 或 `Client`。
7. Server 填写监听端口，默认 `9000`。
8. Client 填写对方 IP 和端口。
9. 点击 `Start`。
10. 连接成功后，在 Chat 区域输入消息，按 Enter 或点击 Send 发送。

首次连接陌生用户时，GUI 会弹出确认窗口：

```text
New peer identity detected.
Peer username: ...
Peer fingerprint: ...
Authentication code: ...
Verify this code with the peer through a trusted channel.
Trust this identity?
```

必须通过可信渠道核对 authentication code。确认双方显示完全一致后再点击 `Trust`。点击 `Cancel` 会拒绝连接。

## Server 和 Client 区别

- Server：监听指定端口，等待一个 client 连接。
- Client：主动连接到 server 的 IP 和端口。

## 首次连接陌生用户

第一次连接某个 username 时，程序不会自动信任对方，会显示：

```text
New peer identity detected.
Peer username: bob
Peer fingerprint: xxxx:xxxx:...
Authentication code: 1234-5678-9012

Verify this code with the peer through a trusted channel.
Type yes to trust this identity:
```

你需要通过可信渠道与对方核对 authentication code，例如当面、电话或已经可信的通信方式。双方看到的 code 必须完全一致。

只有确认一致后才输入：

```text
yes
```

输入其他内容会拒绝连接并断开。

## 再次连接同一用户

如果 `known_hosts.json` 中已有该 username，且 public key/fingerprint 与记录一致，程序会自动通过。

如果同一 username 的 public key 或 fingerprint 变化，程序会拒绝连接并显示：

```text
WARNING: REMOTE IDENTITY HAS CHANGED
This may indicate a man-in-the-middle attack or that the peer regenerated their identity key.
```

不要直接覆盖 `known_hosts.json`。只有在你确认对方确实重新生成了身份密钥后，才手动删除对应记录并重新连接认证。

## 查看本机局域网 IP

Windows PowerShell 或命令提示符中运行：

```powershell
ipconfig
```

查找 IPv4 地址，通常类似 `192.168.x.x` 或 `10.x.x.x`。

## 防火墙和网络注意事项

- Windows 防火墙可能阻止程序监听或连接，首次运行时请允许访问。
- 确保两台电脑在同一局域网或同一 Wi-Fi 下。
- 公共 Wi-Fi 可能启用 AP isolation，导致设备之间无法互连。

## 配置文件

默认目录：

```text
~/.secure-lan-chat/
```

- `identity.json`：本机加密身份文件，v3 不包含明文 `privateKey`。
- `identity.json.bak`：如果存在，通常是旧版明文身份迁移时产生的备份，可能包含明文私钥。测试确认成功后应删除或妥善保存。
- `known_hosts.json`：保存你已经手动信任过的对方身份。

CLI 可以用 `--identity` 指定身份文件，用 `--known-hosts` 指定 known_hosts 文件。GUI 可以在 Identity 区域填写 Identity Path 和 Known Hosts Path。留空时使用默认路径。

同一台电脑模拟两个用户时，必须给两个用户使用不同的 identity 和 known_hosts 文件。

Server / Alice：

```powershell
.\secure-lan-chat-cli.exe --mode server --addr 127.0.0.1:9000 --user alice --identity .\testdata\alice_identity.json --known-hosts .\testdata\alice_known_hosts.json
```

Client / Bob：

```powershell
.\secure-lan-chat-cli.exe --mode client --addr 127.0.0.1:9000 --user bob --identity .\testdata\bob_identity.json --known-hosts .\testdata\bob_known_hosts.json
```

如果真实环境出现 `WARNING: REMOTE IDENTITY HAS CHANGED`，应停止连接并核实对方身份是否变化或是否存在 MITM 风险。如果本机测试时出现该警告，常见原因是复用了旧 known_hosts 或重新生成了测试 identity，需要清理测试文件或使用独立 `--known-hosts`。

## 最简单测试流程

1. 电脑 A 运行 server：

```powershell
.\secure-lan-chat-cli.exe --mode server --addr :9000 --user alice
```

2. 电脑 B 运行 client：

```powershell
.\secure-lan-chat-cli.exe --mode client --addr A_IP:9000 --user bob
```

3. 双方第一次运行时分别设置本地身份密码。
4. 双方第一次互连时核对 authentication code。
5. 双方都输入 `yes` 后开始聊天。
6. 输入 `/quit` 退出。

更多测试方法见 `TESTING.md`。
