// Package trust installs, removes, and verifies Root CA certificates in the
// macOS Keychain using the native `security` command.
package trust

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"os/exec"
)

// Scope selects which macOS Keychain to modify.
type Scope string

const (
	// ScopeSystem installs into /Library/Keychains/System.keychain (all users
	// and browsers; uses sudo when not already root).
	ScopeSystem Scope = "system"
	// ScopeUser installs into the current user's login keychain (no sudo;
	// macOS shows a native authorization dialog).
	ScopeUser Scope = "user"
)

// Runner executes external OS commands. Overridden in tests so unit tests never
// touch the host's keychains.
type Runner interface {
	// RunInteractive runs a command attached to the user's terminal (for sudo / prompts).
	RunInteractive(name string, args ...string) error
	// RunCapture runs a command and returns its combined output.
	RunCapture(name string, args ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) RunInteractive(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func (execRunner) RunCapture(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.Bytes(), err
}

// DefaultRunner returns the real OS command runner.
func DefaultRunner() Runner { return execRunner{} }

// VerifyResult describes the outcome of verifying a certificate against macOS
// trust evaluation (or an explicit CA).
type VerifyResult struct {
	OK     bool
	Engine string
	Output string
}

// IsTrusted reports whether caCert appears to be trusted by this OS right now.
// It is read-only and never prompts the user.
func IsTrusted(r Runner, caCertPath string) (bool, error) {
	return isTrustedOS(r, caCertPath)
}

// Install adds caCertPath to the OS trust store so browsers trust certificates
// signed by it.
func Install(r Runner, caCertPath string, scope Scope, stdout io.Writer) error {
	return installOS(r, caCertPath, scope, stdout)
}

// InstallGUI adds caCertPath to the OS trust store using a native GUI
// authorization prompt (no controlling terminal / TTY required).
func InstallGUI(r Runner, caCertPath string, scope Scope) error {
	return installGUIOs(r, caCertPath, scope)
}

// Remove untrusts and deletes the CA certificate identified by caCertPath and
// parsed cert from the OS trust store.
func Remove(r Runner, caCertPath string, caCert *x509.Certificate, scope Scope, stdout io.Writer) error {
	return removeOS(r, caCertPath, caCert, scope, stdout)
}

// RemoveGUI untrusts and deletes the CA certificate using a native GUI
// authorization prompt (no controlling terminal / TTY required).
func RemoveGUI(r Runner, caCertPath string, caCert *x509.Certificate, scope Scope) error {
	return removeGUIOs(r, caCertPath, caCert, scope)
}

// InstallCommand returns a copy-pasteable shell command that trusts caCertPath
// in the OS trust store when run in an interactive terminal. Returns "" on
// platforms where manual CLI installation is not supported.
func InstallCommand(r Runner, caCertPath string, scope Scope) string {
	return installCommandOS(r, caCertPath, scope)
}

// RemoveCommand returns a copy-pasteable shell command that removes caCertPath
// (and its certificate entry when caCert is non-nil) from the OS trust store.
// Returns "" on platforms where manual CLI removal is not supported.
func RemoveCommand(r Runner, caCertPath string, caCert *x509.Certificate, scope Scope) string {
	return removeCommandOS(r, caCertPath, caCert, scope)
}

// VerifyCert evaluates leafCertPath using the OS TLS policy engine (on macOS:
// `security verify-cert -p ssl`). When caCertPath is non-empty, verification is
// performed solely against that CA without consulting system keychains.
func VerifyCert(r Runner, leafCertPath, caCertPath, host string) (VerifyResult, error) {
	return verifyCertOS(r, leafCertPath, caCertPath, host)
}

func formatCmd(name string, args []string) string {
	out := name
	for _, a := range args {
		out += " " + a
	}
	return out
}

func wrapExecErr(action, name string, args []string, err error) error {
	return fmt.Errorf("%s failed (%s): %w", action, formatCmd(name, args), err)
}
