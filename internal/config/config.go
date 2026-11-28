// Package config reads and writes the user's CLI settings file.
//
// Settings are deliberately few: which Portal to talk to and whether to check for updates.
// Credentials never live here (see package auth), and server endpoints are discovered from the
// Portal at login rather than configured by hand.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// DefaultPortal is the production Portal.
const DefaultPortal = "https://portal.hsulab.net"

// Config is the persisted settings file.
type Config struct {
	Portal         string `yaml:"portal,omitempty"`
	UpdateNotifier *bool  `yaml:"update_notifier,omitempty"`
	Output         string `yaml:"output,omitempty"`

	path string
}

// Keys lists the settable keys, in display order.
var Keys = []string{"portal", "update_notifier", "output"}

// Dir returns the configuration directory: $HSULAB_CONFIG_DIR, else $XDG_CONFIG_HOME/hsulab,
// else ~/.config/hsulab (%AppData%\hsulab on Windows).
func Dir() (string, error) {
	if dir := os.Getenv("HSULAB_CONFIG_DIR"); dir != "" {
		return dir, nil
	}
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, "hsulab"), nil
	}
	if runtime.GOOS == "windows" {
		if dir := os.Getenv("AppData"); dir != "" {
			return filepath.Join(dir, "hsulab"), nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("locate home directory: %w", err)
	}
	return filepath.Join(home, ".config", "hsulab"), nil
}

// Load reads the settings file; a missing file yields defaults.
func Load() (*Config, error) {
	dir, err := Dir()
	if err != nil {
		return nil, err
	}
	cfg := &Config{path: filepath.Join(dir, "config.yaml")}
	data, err := os.ReadFile(cfg.path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", cfg.path, err)
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", cfg.path, err)
	}
	return cfg, nil
}

// Save writes the settings file with owner-only permissions.
func (c *Config) Save() error {
	if err := os.MkdirAll(filepath.Dir(c.path), 0o700); err != nil {
		return err
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	return writeFileAtomic(c.path, data, 0o600)
}

// Path is the settings file location.
func (c *Config) Path() string { return c.path }

// PortalURL resolves the Portal origin: $HSULAB_PORTAL, then the file, then the default.
func (c *Config) PortalURL() string {
	if v := os.Getenv("HSULAB_PORTAL"); v != "" {
		return v
	}
	if c.Portal != "" {
		return c.Portal
	}
	return DefaultPortal
}

// UpdateNotifierEnabled reports whether the daily update notice is on.
func (c *Config) UpdateNotifierEnabled() bool {
	if os.Getenv("HSULAB_NO_UPDATE_NOTIFIER") != "" {
		return false
	}
	return c.UpdateNotifier == nil || *c.UpdateNotifier
}

// Get returns a key's effective value.
func (c *Config) Get(key string) (string, error) {
	switch key {
	case "portal":
		return c.PortalURL(), nil
	case "update_notifier":
		return strconv.FormatBool(c.UpdateNotifierEnabled()), nil
	case "output":
		return c.Output, nil
	}
	return "", fmt.Errorf("unknown key %q (known: %s)", key, strings.Join(Keys, ", "))
}

// Set validates and stores a key.
func (c *Config) Set(key, value string) error {
	switch key {
	case "portal":
		origin, err := NormalizeOrigin(value)
		if err != nil {
			return err
		}
		c.Portal = origin
	case "update_notifier":
		switch value {
		case "true", "false":
			enabled := value == "true"
			c.UpdateNotifier = &enabled
		default:
			return errors.New("update_notifier must be true or false")
		}
	case "output":
		if value != "" && !slices.Contains([]string{"table", "json", "yaml"}, value) {
			return errors.New("output must be table, json or yaml")
		}
		c.Output = value
	default:
		return fmt.Errorf("unknown key %q (known: %s)", key, strings.Join(Keys, ", "))
	}
	return nil
}

// NormalizeOrigin accepts an https origin (http only for loopback development servers).
func NormalizeOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not a URL", raw)
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q must be an origin without a path", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if host := u.Hostname(); host != "localhost" && host != "127.0.0.1" && host != "::1" &&
			!strings.HasSuffix(host, ".localhost") && !strings.HasSuffix(host, ".test") {
			return "", fmt.Errorf("%q must use https", raw)
		}
	default:
		return "", fmt.Errorf("%q must use https", raw)
	}
	return u.Scheme + "://" + u.Host, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil && runtime.GOOS != "windows" {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// WriteFileAtomic is exported for sibling packages that store state next to the settings file.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, data, mode)
}

// WriteFileAtomicIfMissing creates an empty owner-only file when none exists (lock files).
func WriteFileAtomicIfMissing(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}
