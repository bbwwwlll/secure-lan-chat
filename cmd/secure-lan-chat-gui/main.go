package main

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"secure-lan-chat/internal/appcore"
	"secure-lan-chat/internal/identity"
)

func main() {
	fyneApp := app.New()
	win := fyneApp.NewWindow("Secure LAN Chat")
	win.Resize(fyne.NewSize(820, 720))

	usernameEntry := widget.NewEntry()
	usernameEntry.SetPlaceHolder("alice")
	identityPathEntry := widget.NewEntry()
	identityPathEntry.SetPlaceHolder("optional, empty uses default path")
	knownHostsPathEntry := widget.NewEntry()
	knownHostsPathEntry.SetPlaceHolder("optional, empty uses default path")
	passphraseEntry := widget.NewPasswordEntry()
	passphraseEntry.SetPlaceHolder("local identity passphrase")
	unlockButton := widget.NewButton("Unlock/Create Identity", nil)
	localFingerprint := widget.NewLabel("-")

	modeSelect := widget.NewRadioGroup([]string{"Server", "Client"}, nil)
	modeSelect.Horizontal = true
	modeSelect.SetSelected("Server")
	listenPortEntry := widget.NewEntry()
	listenPortEntry.SetText("9000")
	peerIPEntry := widget.NewEntry()
	peerIPEntry.SetPlaceHolder("127.0.0.1")
	peerPortEntry := widget.NewEntry()
	peerPortEntry.SetText("9000")
	startButton := widget.NewButton("Start", nil)
	disconnectButton := widget.NewButton("Disconnect", nil)
	statusLabel := widget.NewLabel("Load or create an identity to start.")

	peerUsernameLabel := widget.NewLabel("-")
	peerFingerprintLabel := widget.NewLabel("-")
	authCodeLabel := widget.NewLabel("-")
	trustStatusLabel := widget.NewLabel("Not connected")

	messageLog := widget.NewMultiLineEntry()
	messageLog.Wrapping = fyne.TextWrapWord
	messageLog.Disable()
	messageInput := widget.NewEntry()
	messageInput.SetPlaceHolder("Type a message")
	sendButton := widget.NewButton("Send", nil)

	startButton.Disable()
	disconnectButton.Disable()
	sendButton.Disable()

	var chatApp *appcore.ClientApp
	var logMu sync.Mutex

	ui := func(fn func()) {
		fyne.Do(fn)
	}

	setStatus := func(message string) {
		ui(func() {
			statusLabel.SetText(message)
		})
	}

	appendMessage := func(line string) {
		ui(func() {
			logMu.Lock()
			defer logMu.Unlock()
			if messageLog.Text == "" {
				messageLog.SetText(line)
				return
			}
			messageLog.SetText(messageLog.Text + "\n" + line)
		})
	}

	callbacks := appcore.Callbacks{
		OnStatus: func(message string) {
			setStatus(message)
		},
		OnError: func(err error) {
			ui(func() {
				statusLabel.SetText(err.Error())
				dialog.ShowError(err, win)
				startButton.Enable()
				disconnectButton.Disable()
				sendButton.Disable()
			})
		},
		OnMessageReceived: func(peer string, text string) {
			appendMessage(fmt.Sprintf("[%s] %s", peer, text))
		},
		OnPeerAuthRequired: func(info appcore.PeerAuthInfo) bool {
			result := make(chan bool, 1)
			ui(func() {
				peerUsernameLabel.SetText(info.Username)
				peerFingerprintLabel.SetText(info.Fingerprint)
				authCodeLabel.SetText(info.AuthenticationCode)
				trustStatusLabel.SetText("Waiting for manual verification")

				message := fmt.Sprintf(
					"Peer username: %s\nPeer fingerprint: %s\nAuthentication code: %s\n\nVerify this code with the peer through a trusted channel.\n\nTrust this identity?",
					info.Username,
					info.Fingerprint,
					info.AuthenticationCode,
				)
				label := widget.NewLabel(message)
				label.Wrapping = fyne.TextWrapWord

				dialog.NewCustomConfirm(
					"New peer identity detected.",
					"Trust",
					"Cancel",
					label,
					func(trusted bool) {
						result <- trusted
					},
					win,
				).Show()
			})
			trusted := <-result
			ui(func() {
				if trusted {
					trustStatusLabel.SetText("Trusted")
				} else {
					trustStatusLabel.SetText("Rejected")
				}
			})
			return trusted
		},
		OnPeerTrusted: func(info appcore.PeerAuthInfo) {
			ui(func() {
				trustStatusLabel.SetText("Trusted and saved")
			})
		},
		OnIdentityChanged: func(info appcore.IdentityInfo) {
			ui(func() {
				localFingerprint.SetText(info.Fingerprint)
				startButton.Enable()
				statusLabel.SetText("Identity loaded.")
			})
		},
		OnConnected: func(peer appcore.IdentityInfo) {
			ui(func() {
				peerUsernameLabel.SetText(peer.Username)
				peerFingerprintLabel.SetText(peer.Fingerprint)
				trustStatusLabel.SetText("Connected")
				startButton.Disable()
				disconnectButton.Enable()
				sendButton.Enable()
			})
		},
	}
	chatApp = appcore.NewWithConfig(appcore.Config{}, callbacks)

	unlockButton.OnTapped = func() {
		username := strings.TrimSpace(usernameEntry.Text)
		passphrase := []byte(passphraseEntry.Text)
		identityPath := strings.TrimSpace(identityPathEntry.Text)
		knownHostsPath := strings.TrimSpace(knownHostsPathEntry.Text)
		if username == "" {
			dialog.ShowInformation("Missing username", "Enter a username before loading identity.", win)
			return
		}
		if len(passphrase) == 0 {
			dialog.ShowInformation("Missing passphrase", "Enter a local identity passphrase.", win)
			return
		}

		unlockButton.Disable()
		setStatus("Loading identity...")
		chatApp = appcore.NewWithConfig(appcore.Config{KnownHostsPath: knownHostsPath}, callbacks)
		go func() {
			err := chatApp.LoadIdentity(username, identityPath, passphrase)
			for i := range passphrase {
				passphrase[i] = 0
			}
			ui(func() {
				unlockButton.Enable()
			})
			if err != nil {
				ui(func() {
					if errors.Is(err, identity.ErrUnlockIdentity) {
						dialog.ShowError(fmt.Errorf("Failed to unlock identity: invalid passphrase or corrupted identity file"), win)
						statusLabel.SetText("Failed to unlock identity.")
						return
					}
					dialog.ShowError(err, win)
					statusLabel.SetText(err.Error())
				})
			}
		}()
	}

	startButton.OnTapped = func() {
		mode := modeSelect.Selected
		startButton.Disable()
		disconnectButton.Enable()
		sendButton.Disable()
		trustStatusLabel.SetText("Connecting")
		setStatus("Starting...")

		go func() {
			var err error
			if mode == "Server" {
				port := strings.TrimSpace(listenPortEntry.Text)
				if port == "" {
					port = "9000"
				}
				err = chatApp.StartServer(":" + port)
			} else {
				ip := strings.TrimSpace(peerIPEntry.Text)
				port := strings.TrimSpace(peerPortEntry.Text)
				if port == "" {
					port = "9000"
				}
				if ip == "" {
					err = fmt.Errorf("client peer IP is required")
				} else {
					err = chatApp.StartClient(ip + ":" + port)
				}
			}
			if err != nil {
				ui(func() {
					dialog.ShowError(err, win)
					statusLabel.SetText(err.Error())
					startButton.Enable()
					disconnectButton.Disable()
					sendButton.Disable()
					trustStatusLabel.SetText("Not connected")
				})
			}
		}()
	}

	disconnectButton.OnTapped = func() {
		if err := chatApp.Disconnect(); err != nil {
			dialog.ShowError(err, win)
		}
		startButton.Enable()
		disconnectButton.Disable()
		sendButton.Disable()
		trustStatusLabel.SetText("Disconnected")
	}

	sendCurrentMessage := func() {
		text := strings.TrimSpace(messageInput.Text)
		if text == "" {
			return
		}
		if err := chatApp.SendMessage(text); err != nil {
			dialog.ShowError(err, win)
			return
		}
		appendMessage(fmt.Sprintf("[me] %s", text))
		messageInput.SetText("")
	}
	sendButton.OnTapped = sendCurrentMessage
	messageInput.OnSubmitted = func(_ string) {
		sendCurrentMessage()
	}

	identityArea := widget.NewCard("Identity", "", container.NewVBox(
		widget.NewLabel("Username"),
		usernameEntry,
		widget.NewLabel("Identity Path"),
		identityPathEntry,
		widget.NewLabel("Known Hosts Path"),
		knownHostsPathEntry,
		widget.NewLabel("Passphrase"),
		passphraseEntry,
		unlockButton,
		widget.NewLabel("Local fingerprint"),
		localFingerprint,
	))

	connectionArea := widget.NewCard("Connection", "", container.NewVBox(
		widget.NewLabel("Mode"),
		modeSelect,
		widget.NewLabel("Server listen port"),
		listenPortEntry,
		widget.NewLabel("Client peer IP"),
		peerIPEntry,
		widget.NewLabel("Client peer port"),
		peerPortEntry,
		container.NewHBox(startButton, disconnectButton),
		widget.NewLabel("Status"),
		statusLabel,
	))

	securityArea := widget.NewCard("Security Authentication", "", container.NewVBox(
		widget.NewLabel("Peer username"),
		peerUsernameLabel,
		widget.NewLabel("Peer fingerprint"),
		peerFingerprintLabel,
		widget.NewLabel("Authentication code"),
		authCodeLabel,
		widget.NewLabel("Trust"),
		trustStatusLabel,
	))

	chatArea := widget.NewCard("Chat", "", container.NewBorder(
		nil,
		container.NewBorder(nil, nil, nil, sendButton, messageInput),
		nil,
		nil,
		messageLog,
	))

	content := container.NewVScroll(container.NewVBox(
		identityArea,
		connectionArea,
		securityArea,
		chatArea,
	))
	win.SetContent(content)
	win.SetCloseIntercept(func() {
		_ = chatApp.Disconnect()
		win.Close()
	})
	win.ShowAndRun()
}
