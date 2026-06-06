package main

import "testing"

func TestParseCLIArgsKnownHosts(t *testing.T) {
	cfg, err := parseCLIArgs([]string{
		"--mode", "server",
		"--addr", "127.0.0.1:9000",
		"--user", "alice",
		"--identity", ".\\testdata\\alice_identity.json",
		"--known-hosts", ".\\testdata\\alice_known_hosts.json",
	})
	if err != nil {
		t.Fatalf("parseCLIArgs error: %v", err)
	}

	if cfg.knownHostsPath != ".\\testdata\\alice_known_hosts.json" {
		t.Fatalf("known_hosts path mismatch: %q", cfg.knownHostsPath)
	}
	if cfg.identityPath != ".\\testdata\\alice_identity.json" {
		t.Fatalf("identity path mismatch: %q", cfg.identityPath)
	}
}

func TestParseCLIArgsKnownHostsDefaultEmpty(t *testing.T) {
	cfg, err := parseCLIArgs([]string{
		"--mode", "client",
		"--addr", "127.0.0.1:9000",
		"--user", "bob",
	})
	if err != nil {
		t.Fatalf("parseCLIArgs error: %v", err)
	}

	if cfg.knownHostsPath != "" {
		t.Fatalf("expected empty known_hosts path for default behavior, got %q", cfg.knownHostsPath)
	}
}
