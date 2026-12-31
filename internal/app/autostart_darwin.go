//go:build darwin

package app

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

// AutostartManager controls OS login auto-start integration (macOS LaunchAgent).
type AutostartManager interface {
	Supported() bool
	IsEnabled() bool
	SetEnabled(enabled bool, programArgs []string) error
	PlistPath() string
}

type darwinAutostart struct {
	label string
	path  string
}

// NewAutostartManager returns the macOS LaunchAgent manager for this instance.
func NewAutostartManager(dev bool) AutostartManager {
	label := "hq.okbrain.okcert"
	if dev {
		label = "hq.okbrain.okcert.dev"
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return &darwinAutostart{label: label}
	}
	return &darwinAutostart{
		label: label,
		path:  filepath.Join(home, "Library", "LaunchAgents", label+".plist"),
	}
}

func (d *darwinAutostart) Supported() bool   { return d.path != "" }
func (d *darwinAutostart) PlistPath() string { return d.path }

func (d *darwinAutostart) IsEnabled() bool {
	if d.path == "" {
		return false
	}
	_, err := os.Stat(d.path)
	return err == nil
}

func (d *darwinAutostart) SetEnabled(enabled bool, programArgs []string) error {
	if d.path == "" {
		return fmt.Errorf("cannot determine LaunchAgents directory")
	}
	if !enabled {
		if err := os.Remove(d.path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove LaunchAgent plist: %w", err)
		}
		// Best-effort unload in case launchd had it registered.
		uid := strconv.Itoa(os.Getuid())
		_ = exec.Command("/bin/launchctl", "bootout", "gui/"+uid+"/"+d.label).Run()
		return nil
	}
	if len(programArgs) == 0 {
		return fmt.Errorf("missing executable path for auto-start")
	}
	if err := os.MkdirAll(filepath.Dir(d.path), 0o755); err != nil {
		return fmt.Errorf("create LaunchAgents directory: %w", err)
	}
	data, err := renderLaunchAgentPlist(d.label, programArgs)
	if err != nil {
		return err
	}
	if err := os.WriteFile(d.path, data, 0o644); err != nil {
		return fmt.Errorf("write LaunchAgent plist: %w", err)
	}
	return nil
}

func renderLaunchAgentPlist(label string, programArgs []string) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>`)
	if err := xml.EscapeText(&buf, []byte(label)); err != nil {
		return nil, err
	}
	buf.WriteString(`</string>
  <key>ProgramArguments</key>
  <array>
`)
	for _, arg := range programArgs {
		buf.WriteString("    <string>")
		if err := xml.EscapeText(&buf, []byte(arg)); err != nil {
			return nil, err
		}
		buf.WriteString("</string>\n")
	}
	buf.WriteString(`  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <false/>
  <key>ProcessType</key>
  <string>Interactive</string>
</dict>
</plist>
`)
	return buf.Bytes(), nil
}
