# Release Notes

## v4 GUI Prototype

- Added a Fyne-based desktop GUI prototype: `secure-lan-chat-gui.exe`.
- Kept the existing CLI behavior through `secure-lan-chat-cli.exe`.
- Added `internal/appcore` so CLI and GUI share identity loading, server/client startup, handshake authentication, trust confirmation, message send/receive, disconnect, and error callbacks.
- GUI exposes identity unlock/create, server/client connection controls, peer authentication details, trust confirmation dialog, and chat send/receive panels.
- v4 does not replace the v3 security design. It reuses the existing X25519, HKDF-SHA256, ChaCha20-Poly1305, Ed25519 identity, encrypted `identity.json`, authentication code, and `known_hosts` logic.

## Security Notes

- GUI remains a teaching/testing prototype.
- First connection still requires manual authentication code verification before clicking Trust.
- `identity.json.bak`, when present after migration, may contain a legacy plaintext private key and should be deleted or protected after testing.
