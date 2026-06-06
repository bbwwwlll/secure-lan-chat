@echo off
echo Quick start for Secure LAN Chat v4
echo GUI:
echo   secure-lan-chat-gui.exe
echo CLI server example:
echo   secure-lan-chat-cli.exe --mode server --addr 127.0.0.1:9000 --user alice --identity .\testdata\alice_identity.json --known-hosts .\testdata\alice_known_hosts.json
echo CLI client example:
echo   secure-lan-chat-cli.exe --mode client --addr 127.0.0.1:9000 --user bob --identity .\testdata\bob_identity.json --known-hosts .\testdata\bob_known_hosts.json
pause
