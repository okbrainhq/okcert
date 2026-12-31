//go:build darwin

package trust

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/okbrainhq/okcert/internal/cert"
)

const systemKeychain = "/Library/Keychains/System.keychain"

var geteuid = os.Geteuid

func installOS(r Runner, caCertPath string, scope Scope, stdout io.Writer) error {
	absPath, err := filepath.Abs(caCertPath)
	if err != nil {
		return err
	}
	switch scope {
	case ScopeSystem:
		name, args := maybeSudo("security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", systemKeychain, absPath)
		if stdout != nil {
			fmt.Fprintf(stdout, "Running: %s\n", formatCmd(name, args))
		}
		if err := r.RunInteractive(name, args...); err != nil {
			return wrapExecErr("install CA into macOS System Keychain", name, args, err)
		}
		return nil
	case ScopeUser:
		kc := loginKeychain(r)
		args := []string{"add-trusted-cert", "-r", "trustRoot", "-k", kc, absPath}
		if stdout != nil {
			fmt.Fprintf(stdout, "Running: %s\n", formatCmd("security", args))
		}
		if err := r.RunInteractive("security", args...); err != nil {
			return wrapExecErr("install CA into macOS login keychain", "security", args, err)
		}
		return nil
	default:
		return fmt.Errorf("unknown trust scope %q", scope)
	}
}

func removeOS(r Runner, caCertPath string, caCert *x509.Certificate, scope Scope, stdout io.Writer) error {
	absPath, err := filepath.Abs(caCertPath)
	if err != nil {
		return err
	}
	hashUpper := strings.ToUpper(cert.FingerprintSHA256(caCert))

	var errs []error
	switch scope {
	case ScopeSystem:
		name1, args1 := maybeSudo("security", "remove-trusted-cert", "-d", absPath)
		if stdout != nil {
			fmt.Fprintf(stdout, "Running: %s\n", formatCmd(name1, args1))
		}
		if err := r.RunInteractive(name1, args1...); err != nil {
			errs = append(errs, wrapExecErr("remove trust setting", name1, args1, err))
		}
		name2, args2 := maybeSudo("security", "delete-certificate", "-Z", hashUpper, systemKeychain)
		if stdout != nil {
			fmt.Fprintf(stdout, "Running: %s\n", formatCmd(name2, args2))
		}
		if err := r.RunInteractive(name2, args2...); err != nil {
			errs = append(errs, wrapExecErr("delete CA certificate from System Keychain", name2, args2, err))
		}
	case ScopeUser:
		kc := loginKeychain(r)
		args1 := []string{"remove-trusted-cert", absPath}
		if stdout != nil {
			fmt.Fprintf(stdout, "Running: %s\n", formatCmd("security", args1))
		}
		if err := r.RunInteractive("security", args1...); err != nil {
			errs = append(errs, wrapExecErr("remove user trust setting", "security", args1, err))
		}
		args2 := []string{"delete-certificate", "-Z", hashUpper, "-t", kc}
		if stdout != nil {
			fmt.Fprintf(stdout, "Running: %s\n", formatCmd("security", args2))
		}
		if err := r.RunInteractive("security", args2...); err != nil {
			errs = append(errs, wrapExecErr("delete CA certificate from login keychain", "security", args2, err))
		}
	default:
		return fmt.Errorf("unknown trust scope %q", scope)
	}
	return errors.Join(errs...)
}

func installGUIOs(r Runner, caCertPath string, scope Scope) error {
	absPath, err := filepath.Abs(caCertPath)
	if err != nil {
		return err
	}
	switch scope {
	case ScopeSystem:
		if geteuid() == 0 {
			out, err := r.RunCapture("/usr/bin/security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", systemKeychain, absPath)
			if err != nil {
				return guiExecErr("install CA into macOS System Keychain", out, err)
			}
			return nil
		}
		script := `on run argv
do shell script "/usr/bin/security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain " & quoted form of (item 1 of argv) with administrator privileges
end run`
		out, err := r.RunCapture("/usr/bin/osascript", "-e", script, "--", absPath)
		if err != nil {
			return guiExecErr("install CA into macOS System Keychain", out, err)
		}
		return nil
	case ScopeUser:
		kc := loginKeychain(r)
		out, err := r.RunCapture("/usr/bin/security", "add-trusted-cert", "-r", "trustRoot", "-k", kc, absPath)
		if err != nil {
			return guiExecErr("install CA into macOS login keychain", out, err)
		}
		return nil
	default:
		return fmt.Errorf("unknown trust scope %q", scope)
	}
}

func removeGUIOs(r Runner, caCertPath string, caCert *x509.Certificate, scope Scope) error {
	absPath, err := filepath.Abs(caCertPath)
	if err != nil {
		return err
	}
	hashUpper := strings.ToUpper(cert.FingerprintSHA256(caCert))

	switch scope {
	case ScopeSystem:
		if geteuid() == 0 {
			_, _ = r.RunCapture("/usr/bin/security", "remove-trusted-cert", "-d", absPath)
			out, err := r.RunCapture("/usr/bin/security", "delete-certificate", "-Z", hashUpper, systemKeychain)
			if err != nil && !isNotFoundErr(out) {
				return guiExecErr("remove CA from macOS System Keychain", out, err)
			}
			return nil
		}
		script := `on run argv
set certPath to item 1 of argv
set certHash to item 2 of argv
do shell script "(/usr/bin/security remove-trusted-cert -d " & quoted form of certPath & " >/dev/null 2>&1 || true); /usr/bin/security delete-certificate -Z " & quoted form of certHash & " /Library/Keychains/System.keychain" with administrator privileges
end run`
		out, err := r.RunCapture("/usr/bin/osascript", "-e", script, "--", absPath, hashUpper)
		if err != nil && !isNotFoundErr(out) {
			return guiExecErr("remove CA from macOS System Keychain", out, err)
		}
		return nil
	case ScopeUser:
		kc := loginKeychain(r)
		_, _ = r.RunCapture("/usr/bin/security", "remove-trusted-cert", absPath)
		out, err := r.RunCapture("/usr/bin/security", "delete-certificate", "-Z", hashUpper, "-t", kc)
		if err != nil && !isNotFoundErr(out) {
			return guiExecErr("remove CA from macOS login keychain", out, err)
		}
		return nil
	default:
		return fmt.Errorf("unknown trust scope %q", scope)
	}
}

func isNotFoundErr(out []byte) bool {
	s := strings.ToLower(string(out))
	return strings.Contains(s, "could not be found") || strings.Contains(s, "unable to find")
}

func guiExecErr(action string, out []byte, err error) error {
	text := strings.TrimSpace(string(out))
	lower := strings.ToLower(text)
	if strings.Contains(lower, "user canceled") || strings.Contains(lower, "user cancelled") || strings.Contains(lower, "(-128)") {
		return errors.New("authorization cancelled by user")
	}
	if text != "" {
		return fmt.Errorf("%s: %s", action, text)
	}
	return fmt.Errorf("%s: %w", action, err)
}

func isTrustedOS(r Runner, caCertPath string) (bool, error) {
	absPath, err := filepath.Abs(caCertPath)
	if err != nil {
		return false, err
	}
	// Verify the CA cert itself against the macOS trust store (local only, no prompts).
	out, err := r.RunCapture("security", "verify-cert", "-c", absPath, "-l", "-L")
	if err == nil {
		return true, nil
	}
	// Non-zero exit normally means untrusted; return false without failing callers.
	_ = out
	return false, nil
}

func verifyCertOS(r Runner, leafCertPath, caCertPath, host string) (VerifyResult, error) {
	absLeaf, err := filepath.Abs(leafCertPath)
	if err != nil {
		return VerifyResult{}, err
	}
	args := []string{"verify-cert", "-c", absLeaf, "-p", "ssl", "-L"}
	if caCertPath != "" {
		absCA, err := filepath.Abs(caCertPath)
		if err != nil {
			return VerifyResult{}, err
		}
		args = append(args, "-r", absCA, "-N")
	}
	if host != "" {
		args = append(args, "-n", host)
	}
	out, err := r.RunCapture("security", args...)
	text := strings.TrimSpace(string(out))
	if err != nil {
		return VerifyResult{OK: false, Engine: "macOS Security.framework", Output: text}, err
	}
	return VerifyResult{OK: true, Engine: "macOS Security.framework", Output: text}, nil
}

func maybeSudo(name string, args ...string) (string, []string) {
	if geteuid() == 0 {
		return name, args
	}
	return "sudo", append([]string{name}, args...)
}

func loginKeychain(r Runner) string {
	if out, err := r.RunCapture("security", "default-keychain", "-d", "user"); err == nil {
		p := strings.TrimSpace(string(out))
		p = strings.Trim(p, `"`)
		if p != "" {
			return p
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, "Library", "Keychains", "login.keychain-db")
	}
	return "login.keychain-db"
}
