package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"

	"secure-lan-chat/internal/appcore"
	"secure-lan-chat/internal/identity"
)

type cliConfig struct {
	mode           string
	addr           string
	user           string
	identityPath   string
	knownHostsPath string
}

func main() {
	log.SetFlags(0)

	cfg, err := parseCLIArgs(os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}

	run(cfg)
}

func parseCLIArgs(args []string) (cliConfig, error) {
	fs := flag.NewFlagSet("secure-lan-chat", flag.ContinueOnError)
	mode := fs.String("mode", "", "server or client")
	addr := fs.String("addr", ":9000", "listen or connect address")
	user := fs.String("user", "", "username")
	identityPath := fs.String("identity", "", "path to identity file (optional)")
	knownHostsPath := fs.String("known-hosts", "", "path to known_hosts file (optional)")
	if err := fs.Parse(args); err != nil {
		return cliConfig{}, err
	}
	if *mode == "" {
		return cliConfig{}, fmt.Errorf("--mode must be specified (server or client)")
	}
	if *user == "" {
		return cliConfig{}, fmt.Errorf("--user must be specified")
	}
	return cliConfig{
		mode:           *mode,
		addr:           *addr,
		user:           *user,
		identityPath:   *identityPath,
		knownHostsPath: *knownHostsPath,
	}, nil
}

func run(cfg cliConfig) {
	var app *appcore.ClientApp
	connected := make(chan struct{})
	failedBeforeConnect := make(chan struct{})
	var connectedOnce sync.Once
	var failedOnce sync.Once

	app = appcore.NewWithConfig(appcore.Config{KnownHostsPath: cfg.knownHostsPath}, appcore.Callbacks{
		OnStatus: func(message string) {
			fmt.Println(message)
		},
		OnError: func(err error) {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			if app == nil || !app.IsConnected() {
				failedOnce.Do(func() { close(failedBeforeConnect) })
			}
		},
		OnMessageReceived: func(peer string, text string) {
			fmt.Printf("\n[%s] %s\n> ", peer, text)
		},
		OnPeerAuthRequired: confirmPeerTrustCLI,
		OnPeerTrusted: func(info appcore.PeerAuthInfo) {
			fmt.Println("Trusted peer identity added to known_hosts.")
		},
		OnConnected: func(peer appcore.IdentityInfo) {
			connectedOnce.Do(func() { close(connected) })
		},
	})

	if err := app.LoadIdentityInteractive(cfg.user, cfg.identityPath); err != nil {
		if errors.Is(err, identity.ErrUnlockIdentity) {
			fmt.Fprintln(os.Stderr, "Failed to unlock identity: invalid passphrase or corrupted identity file")
			os.Exit(1)
		}
		log.Fatalf("failed to load/create identity: %v", err)
	}

	switch cfg.mode {
	case "server":
		if err := app.StartServer(cfg.addr); err != nil {
			log.Fatalf("%v", err)
		}
	case "client":
		if err := app.StartClient(cfg.addr); err != nil {
			log.Fatalf("%v", err)
		}
	default:
		log.Fatalf("invalid mode: %s", cfg.mode)
	}

	select {
	case <-connected:
	case <-failedBeforeConnect:
		os.Exit(1)
	}

	chatLoop(app)
}

func confirmPeerTrustCLI(info appcore.PeerAuthInfo) bool {
	fmt.Println()
	fmt.Println("New peer identity detected.")
	fmt.Printf("Peer username: %s\n", info.Username)
	fmt.Printf("Peer fingerprint: %s\n", info.Fingerprint)
	fmt.Printf("Authentication code: %s\n", info.AuthenticationCode)
	fmt.Println()
	fmt.Println("Verify this code with the peer through a trusted channel.")
	return promptYesNo("Type yes to trust this identity: ")
}

func chatLoop(app *appcore.ClientApp) {
	scanner := bufio.NewScanner(os.Stdin)
	fmt.Println("Chat started. Type /quit to exit.")

	for {
		fmt.Print("> ")
		if !scanner.Scan() {
			break
		}

		input := scanner.Text()
		if input == "/quit" {
			fmt.Println("Exiting...")
			break
		}
		if strings.TrimSpace(input) == "" {
			continue
		}

		if err := app.SendMessage(input); err != nil {
			fmt.Printf("Send error: %v\n", err)
			break
		}
	}

	_ = app.Disconnect()
}

func promptYesNo(prompt string) bool {
	reader := bufio.NewReader(os.Stdin)
	fmt.Print(prompt)
	answer, err := reader.ReadString('\n')
	if err != nil {
		return false
	}
	return strings.TrimSpace(strings.ToLower(answer)) == "yes"
}
