package identity

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// KnownHost 记录已知的身份指纹
type KnownHost struct {
	Username    string `json:"username"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKey"`
	FirstSeen   string `json:"firstSeen"`
}

// KnownHosts 管理 known_hosts 文件
type KnownHosts struct {
	filePath string
	hosts    map[string]*KnownHost // username -> KnownHost
}

// LoadKnownHosts 从文件加载 known_hosts
func LoadKnownHosts(knownHostsPath string) (*KnownHosts, error) {
	if knownHostsPath == "" {
		homeDir, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("failed to get home directory: %w", err)
		}
		knownHostsPath = filepath.Join(homeDir, ".secure-lan-chat", "known_hosts.json")
	}

	kh := &KnownHosts{
		filePath: knownHostsPath,
		hosts:    make(map[string]*KnownHost),
	}

	data, err := os.ReadFile(knownHostsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return kh, nil
		}
		return nil, fmt.Errorf("failed to read known_hosts: %w", err)
	}

	var hostsList []*KnownHost
	if err := json.Unmarshal(data, &hostsList); err != nil {
		return nil, fmt.Errorf("failed to parse known_hosts: %w", err)
	}

	for _, host := range hostsList {
		kh.hosts[host.Username] = host
	}

	return kh, nil
}

// Get returns a known host record by username.
func (kh *KnownHosts) Get(username string) (*KnownHost, bool) {
	host, ok := kh.hosts[username]
	return host, ok
}

// Verify checks whether the username is known and identity material matches.
// Returns true when the host is already trusted, false when unknown.
func (kh *KnownHosts) Verify(username, fingerprint, publicKeyB64 string) (bool, error) {
	if known, exists := kh.hosts[username]; exists {
		if known.Fingerprint != fingerprint || known.PublicKey != publicKeyB64 {
			return false, fmt.Errorf("WARNING: REMOTE IDENTITY HAS CHANGED\nThis may indicate a man-in-the-middle attack or that the peer regenerated their identity key.\nPeer username: %s\nPrevious fingerprint: %s\nCurrent fingerprint: %s", username, known.Fingerprint, fingerprint)
		}
		return true, nil
	}
	return false, nil
}

// Add 添加新的已知主机记录。
func (kh *KnownHosts) Add(username, fingerprint, publicKeyB64, firstSeen string) error {
	if existing, exists := kh.hosts[username]; exists {
		if existing.Fingerprint != fingerprint || existing.PublicKey != publicKeyB64 {
			return fmt.Errorf("cannot override existing known_hosts entry for %q", username)
		}
		return nil
	}

	kh.hosts[username] = &KnownHost{
		Username:    username,
		Fingerprint: fingerprint,
		PublicKey:   publicKeyB64,
		FirstSeen:   firstSeen,
	}
	return kh.Save()
}

// Save 保存 known_hosts 到文件
func (kh *KnownHosts) Save() error {
	dir := filepath.Dir(kh.filePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("failed to create known_hosts directory: %w", err)
	}
	if err := chmodKnownHostsBestEffort(dir, 0700); err != nil {
		return fmt.Errorf("failed to secure known_hosts directory: %w", err)
	}

	var hostsList []*KnownHost
	for _, host := range kh.hosts {
		hostsList = append(hostsList, host)
	}

	data, err := json.MarshalIndent(hostsList, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal known_hosts: %w", err)
	}

	if err := os.WriteFile(kh.filePath, data, 0600); err != nil {
		return fmt.Errorf("failed to write known_hosts: %w", err)
	}
	if err := chmodKnownHostsBestEffort(kh.filePath, 0600); err != nil {
		return fmt.Errorf("failed to secure known_hosts file: %w", err)
	}

	return nil
}

func chmodKnownHostsBestEffort(path string, mode os.FileMode) error {
	if runtime.GOOS == "windows" {
		_ = os.Chmod(path, mode)
		return nil
	}
	return os.Chmod(path, mode)
}
