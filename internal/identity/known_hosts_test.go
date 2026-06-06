package identity

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestKnownHostsUnknownAndVerify(t *testing.T) {
	tmpDir := t.TempDir()
	kh := &KnownHosts{
		filePath: filepath.Join(tmpDir, "known_hosts.json"),
		hosts:    make(map[string]*KnownHost),
	}

	known, err := kh.Verify("alice", "fingerprint", "pubkey")
	if err != nil {
		t.Fatalf("unexpected error for unknown host: %v", err)
	}
	if known {
		t.Fatal("unknown host should not be trusted")
	}
}

func TestKnownHostsVerifyKnownMatch(t *testing.T) {
	tmpDir := t.TempDir()
	kh := &KnownHosts{
		filePath: filepath.Join(tmpDir, "known_hosts.json"),
		hosts:    make(map[string]*KnownHost),
	}

	if err := kh.Add("alice", "fingerprint", "pubkey", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatalf("failed to add host: %v", err)
	}

	ok, err := kh.Verify("alice", "fingerprint", "pubkey")
	if err != nil {
		t.Fatalf("unexpected error for known host: %v", err)
	}
	if !ok {
		t.Fatal("known matching host should be trusted")
	}
}

func TestKnownHostsVerifyMismatch(t *testing.T) {
	tmpDir := t.TempDir()
	kh := &KnownHosts{
		filePath: filepath.Join(tmpDir, "known_hosts.json"),
		hosts:    make(map[string]*KnownHost),
	}

	if err := kh.Add("bob", "old-fp", "pubkey", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatalf("failed to add host: %v", err)
	}

	ok, err := kh.Verify("bob", "new-fp", "pubkey")
	if err == nil {
		t.Fatal("expected fingerprint mismatch error")
	}
	if ok {
		t.Fatal("mismatched fingerprint should not be trusted")
	}
}

func TestKnownHostsVerifyPublicKeyMismatch(t *testing.T) {
	tmpDir := t.TempDir()
	kh := &KnownHosts{
		filePath: filepath.Join(tmpDir, "known_hosts.json"),
		hosts:    make(map[string]*KnownHost),
	}

	if err := kh.Add("bob", "same-fp", "old-pubkey", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatalf("failed to add host: %v", err)
	}

	ok, err := kh.Verify("bob", "same-fp", "new-pubkey")
	if err == nil {
		t.Fatal("expected public key mismatch error")
	}
	if ok {
		t.Fatal("mismatched public key should not be trusted")
	}
}

func TestKnownHostsCustomPathsAreIndependent(t *testing.T) {
	tmpDir := t.TempDir()
	alicePath := filepath.Join(tmpDir, "alice", "known_hosts.json")
	bobPath := filepath.Join(tmpDir, "bob", "known_hosts.json")

	aliceHosts, err := LoadKnownHosts(alicePath)
	if err != nil {
		t.Fatalf("LoadKnownHosts alice error: %v", err)
	}
	bobHosts, err := LoadKnownHosts(bobPath)
	if err != nil {
		t.Fatalf("LoadKnownHosts bob error: %v", err)
	}

	if err := aliceHosts.Add("bob", "bob-fp", "bob-pubkey", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatalf("failed to add bob to alice known_hosts: %v", err)
	}

	if trusted, err := bobHosts.Verify("bob", "bob-fp", "bob-pubkey"); err != nil {
		t.Fatalf("unexpected bob known_hosts error: %v", err)
	} else if trusted {
		t.Fatal("separate known_hosts path should not share alice's entries")
	}

	reloadedAlice, err := LoadKnownHosts(alicePath)
	if err != nil {
		t.Fatalf("reload alice known_hosts error: %v", err)
	}
	if trusted, err := reloadedAlice.Verify("bob", "bob-fp", "bob-pubkey"); err != nil {
		t.Fatalf("unexpected alice known_hosts error: %v", err)
	} else if !trusted {
		t.Fatal("alice known_hosts should contain bob entry")
	}
}

func TestKnownHostsSaveCreatesParentDirectory(t *testing.T) {
	tmpDir := t.TempDir()
	knownHostsPath := filepath.Join(tmpDir, "nested", "state", "known_hosts.json")

	kh, err := LoadKnownHosts(knownHostsPath)
	if err != nil {
		t.Fatalf("LoadKnownHosts error: %v", err)
	}
	if err := kh.Add("alice", "alice-fp", "alice-pubkey", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatalf("Add error: %v", err)
	}

	if _, err := os.Stat(knownHostsPath); err != nil {
		t.Fatalf("expected known_hosts file to be created: %v", err)
	}
}
