// Package config persists NetKit settings in the user's config directory.
package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

type Config struct {
	// GitHubRepo is "owner/name"; releases there feed the in-app updater.
	GitHubRepo string `json:"githubRepo"`
	// GitHubToken is only needed for a private repository.
	GitHubToken           string `json:"githubToken"`
	CheckUpdatesOnStartup bool   `json:"checkUpdatesOnStartup"`
	Notifications         bool   `json:"notifications"`
	// DNS propagation defaults.
	DNSIntervalSec int `json:"dnsIntervalSec"`
	// Ping defaults.
	PingIntervalMs int `json:"pingIntervalMs"`
	// OTXAPIKey is the optional AlienVault OTX key sent by the OSINT map.
	OTXAPIKey string `json:"otxApiKey"`
}

func Default() Config {
	return Config{
		GitHubRepo:            "AurelienLab/NetKit",
		CheckUpdatesOnStartup: true,
		Notifications:         true,
		DNSIntervalSec:        30,
		PingIntervalMs:        1000,
	}
}

type Store struct {
	mu   sync.Mutex
	path string
	cfg  Config
}

// Open loads the config file, creating defaults when missing.
func Open(appName string) (*Store, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	dir = filepath.Join(dir, appName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "config.json"), cfg: Default()}
	data, err := os.ReadFile(s.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, s.save()
	case err != nil:
		return nil, err
	}
	if err := json.Unmarshal(data, &s.cfg); err != nil {
		return nil, err
	}
	// An empty repository falls back to the built-in default, so configs
	// written by older versions still find their updates.
	if s.cfg.GitHubRepo == "" {
		s.cfg.GitHubRepo = Default().GitHubRepo
	}
	return s, nil
}

func (s *Store) Path() string { return s.path }

func (s *Store) Get() Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

func (s *Store) Set(c Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.DNSIntervalSec < 5 {
		c.DNSIntervalSec = 5
	}
	if c.PingIntervalMs < 100 {
		c.PingIntervalMs = 100
	}
	s.cfg = c
	return s.save()
}

func (s *Store) save() error {
	data, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, data, 0o600)
}
