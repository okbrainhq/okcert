// Package app implements the local Web UI backend, HTTPS reverse proxy
// manager, client CA trust manager, macOS auto-start integration, and menu bar
// control pipe for okcert.
package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/okbrainhq/okcert/internal/cert"
)

const (
	ModeServer        = "server"
	ModeClient        = "client"
	DefaultListenPort = 443
	DefaultAppPort    = 4791
	DefaultDevAppPort = 4792
	settingsFileName  = "settings.json"
)

// ClientCertRecord persists metadata about a CA certificate imported in Client mode.
type ClientCertRecord struct {
	ID           string `json:"id"` // lowercase SHA-256 hex
	Filename     string `json:"filename"`
	CommonName   string `json:"commonName"`
	Organization string `json:"organization,omitempty"`
	NotBefore    string `json:"notBefore"`
	NotAfter     string `json:"notAfter"`
	AddedAt      string `json:"addedAt"`
	File         string `json:"file"` // filename inside <stateDir>/client-cas/
}

// Settings holds persisted application state in <stateDir>/settings.json.
type Settings struct {
	Mode        string             `json:"mode"`
	Target      string             `json:"target"`
	ListenPort  int                `json:"listenPort"`
	Autostart   bool               `json:"autostart"`
	ClientCerts []ClientCertRecord `json:"clientCerts"`
}

func defaultSettings() Settings {
	return Settings{
		Mode:        ModeServer,
		Target:      "",
		ListenPort:  DefaultListenPort,
		Autostart:   false,
		ClientCerts: []ClientCertRecord{},
	}
}

func loadSettings(dir string) (Settings, error) {
	path := filepath.Join(dir, settingsFileName)
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return defaultSettings(), nil
	}
	if err != nil {
		return defaultSettings(), err
	}
	s := defaultSettings()
	if err := json.Unmarshal(data, &s); err != nil {
		return defaultSettings(), fmt.Errorf("parse %s: %w", path, err)
	}
	if s.Mode != ModeServer && s.Mode != ModeClient {
		s.Mode = ModeServer
	}
	if s.ListenPort < 1 || s.ListenPort > 65535 {
		s.ListenPort = DefaultListenPort
	}
	if s.ClientCerts == nil {
		s.ClientCerts = []ClientCertRecord{}
	}
	return s, nil
}

func saveSettings(dir string, s Settings) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if s.ClientCerts == nil {
		s.ClientCerts = []ClientCertRecord{}
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return cert.WriteSecret(filepath.Join(dir, settingsFileName), data)
}

// NormalizeTarget parses a target like "prodbox.local:3000", "127.0.0.1:3000",
// "http://prodbox.local:3000", or "https://127.0.0.1:8080".
// Returns the cleaned display string and parsed upstream URL.
func NormalizeTarget(raw string) (string, *url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil, errors.New("enter a target host and port, e.g. prodbox.local:3000")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", nil, errors.New("target cannot contain whitespace")
	}
	hasScheme := strings.Contains(s, "://")
	candidate := s
	if !hasScheme {
		// Require host:port when no scheme is provided so typos like "prodbox.local" are caught early.
		host, port, err := net.SplitHostPort(s)
		if err != nil || host == "" || port == "" {
			return "", nil, errors.New("use host:port format, e.g. prodbox.local:3000 or 127.0.0.1:3000")
		}
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return "", nil, errors.New("target port must be between 1 and 65535")
		}
		candidate = "http://" + s
	}
	u, err := url.Parse(candidate)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", nil, errors.New("invalid target; use host:port (e.g. prodbox.local:3000) or http(s)://host:port")
	}
	if u.User != nil {
		return "", nil, errors.New("target must not contain credentials")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return "", nil, errors.New("target port must be between 1 and 65535")
		}
	}
	display := s
	if !hasScheme {
		display = u.Host
	} else {
		display = u.String()
	}
	return display, u, nil
}
