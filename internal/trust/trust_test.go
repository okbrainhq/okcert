package trust

import (
	"bytes"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/okbrainhq/okcert/internal/cert"
)

type recordedCall struct {
	name string
	args []string
}

type fakeRunner struct {
	interactive []recordedCall
	capture     []recordedCall
	captureOut  map[string]string
}

func (f *fakeRunner) RunInteractive(name string, args ...string) error {
	f.interactive = append(f.interactive, recordedCall{name: name, args: append([]string(nil), args...)})
	return nil
}

func (f *fakeRunner) RunCapture(name string, args ...string) ([]byte, error) {
	f.capture = append(f.capture, recordedCall{name: name, args: append([]string(nil), args...)})
	if f.captureOut != nil {
		if out, ok := f.captureOut[formatCmd(name, args)]; ok {
			return []byte(out), nil
		}
	}
	return nil, nil
}

func TestDarwinInstallAndRemoveCommands(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only keychain command test")
	}
	dir := t.TempDir()
	ca, err := cert.NewCA("Unit Test CA", 3650, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.SaveCA(dir, ca); err != nil {
		t.Fatal(err)
	}
	caCertPath := filepath.Join(dir, cert.CACertFileName)

	// Test system scope as non-root (expects sudo).
	origUID := geteuid
	geteuid = func() int { return 501 }
	t.Cleanup(func() { geteuid = origUID })

	fr := &fakeRunner{}
	var out bytes.Buffer
	if err := Install(fr, caCertPath, ScopeSystem, &out); err != nil {
		t.Fatalf("Install(system): %v", err)
	}
	wantInstall := []recordedCall{{
		name: "sudo",
		args: []string{"security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", caCertPath},
	}}
	if !reflect.DeepEqual(fr.interactive, wantInstall) {
		t.Fatalf("Install(system) calls = %#v, want %#v", fr.interactive, wantInstall)
	}

	// Test remove in system scope.
	fr = &fakeRunner{}
	if err := Remove(fr, caCertPath, ca.Cert, ScopeSystem, &out); err != nil {
		t.Fatalf("Remove(system): %v", err)
	}
	wantHash := strings.ToUpper(cert.FingerprintSHA256(ca.Cert))
	wantRemove := []recordedCall{
		{name: "sudo", args: []string{"security", "remove-trusted-cert", "-d", caCertPath}},
		{name: "sudo", args: []string{"security", "delete-certificate", "-Z", wantHash, "/Library/Keychains/System.keychain"}},
	}
	if !reflect.DeepEqual(fr.interactive, wantRemove) {
		t.Fatalf("Remove(system) calls = %#v, want %#v", fr.interactive, wantRemove)
	}

	// Test user scope (no sudo).
	fr = &fakeRunner{
		captureOut: map[string]string{
			"security default-keychain -d user": "    \"/Users/test/Library/Keychains/login.keychain-db\"\n",
		},
	}
	if err := Install(fr, caCertPath, ScopeUser, &out); err != nil {
		t.Fatalf("Install(user): %v", err)
	}
	wantUserInstall := []recordedCall{{
		name: "security",
		args: []string{"add-trusted-cert", "-r", "trustRoot", "-k", "/Users/test/Library/Keychains/login.keychain-db", caCertPath},
	}}
	if !reflect.DeepEqual(fr.interactive, wantUserInstall) {
		t.Fatalf("Install(user) calls = %#v, want %#v", fr.interactive, wantUserInstall)
	}

	// Test GUI system install & remove (uses osascript with argv, no TTY/sudo).
	fr = &fakeRunner{}
	if err := InstallGUI(fr, caCertPath, ScopeSystem); err != nil {
		t.Fatalf("InstallGUI(system): %v", err)
	}
	if len(fr.capture) != 1 || fr.capture[0].name != "/usr/bin/osascript" {
		t.Fatalf("InstallGUI(system) calls = %#v, want single /usr/bin/osascript call", fr.capture)
	}
	if gotPath := fr.capture[0].args[len(fr.capture[0].args)-1]; gotPath != caCertPath {
		t.Fatalf("InstallGUI(system) argv path = %q, want %q", gotPath, caCertPath)
	}

	fr = &fakeRunner{}
	if err := RemoveGUI(fr, caCertPath, ca.Cert, ScopeSystem); err != nil {
		t.Fatalf("RemoveGUI(system): %v", err)
	}
	if len(fr.capture) != 1 || fr.capture[0].name != "/usr/bin/osascript" {
		t.Fatalf("RemoveGUI(system) calls = %#v, want single /usr/bin/osascript call", fr.capture)
	}
	args := fr.capture[0].args
	if args[len(args)-2] != caCertPath || args[len(args)-1] != wantHash {
		t.Fatalf("RemoveGUI(system) argv = %#v, want path=%q hash=%q", args, caCertPath, wantHash)
	}

	// Test copyable CLI command formatting (including paths with spaces/quotes).
	gotInstallCmd := InstallCommand(fr, caCertPath, ScopeSystem)
	wantInstallCmd := "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain " + shellQuote(caCertPath)
	if gotInstallCmd != wantInstallCmd {
		t.Fatalf("InstallCommand(system) = %q, want %q", gotInstallCmd, wantInstallCmd)
	}
	gotRemoveCmd := RemoveCommand(fr, caCertPath, ca.Cert, ScopeSystem)
	wantRemoveCmd := "sudo security remove-trusted-cert -d " + shellQuote(caCertPath) + "; sudo security delete-certificate -Z " + wantHash + " /Library/Keychains/System.keychain"
	if gotRemoveCmd != wantRemoveCmd {
		t.Fatalf("RemoveCommand(system) = %q, want %q", gotRemoveCmd, wantRemoveCmd)
	}

	spacePath := "/Users/Jane O'Neil/My Certs/ca.crt"
	gotSpaceCmd := InstallCommand(fr, spacePath, ScopeSystem)
	wantSpaceCmd := `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain '/Users/Jane O'\''Neil/My Certs/ca.crt'`
	if gotSpaceCmd != wantSpaceCmd {
		t.Fatalf("InstallCommand(space/quote) = %q, want %q", gotSpaceCmd, wantSpaceCmd)
	}
}

// TestMacOSSecurityFrameworkAcceptsGeneratedCert runs Apple's real
// `security verify-cert -p ssl -N -L` against a temporary CA + leaf cert.
// It is strictly read-only and never touches any macOS Keychain.
func TestMacOSSecurityFrameworkAcceptsGeneratedCert(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only Security.framework test")
	}
	dir := t.TempDir()
	now := time.Now()

	ca, err := cert.NewCA("Apple Policy Test CA", 3650, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.SaveCA(dir, ca); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, cert.CACertFileName)

	sans, err := cert.ParseHosts([]string{"mac-mini.local", "*.dev.local", "192.168.1.50", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.IssueServer(sans, cert.MaxLeafDays, now)
	if err != nil {
		t.Fatal(err)
	}
	leafPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	if err := cert.SaveLeaf(leafPath, keyPath, leaf); err != nil {
		t.Fatal(err)
	}

	r := DefaultRunner()
	// Confirm the temporary CA is NOT trusted in the host's keychain.
	trusted, err := IsTrusted(r, caPath)
	if err != nil {
		t.Fatalf("IsTrusted: %v", err)
	}
	if trusted {
		t.Fatalf("brand new temp CA reported as already trusted")
	}

	// Confirm Apple's SSL policy engine accepts the leaf when anchored at our CA.
	for _, host := range []string{"mac-mini.local", "app.dev.local", "192.168.1.50", "127.0.0.1"} {
		res, err := VerifyCert(r, leafPath, caPath, host)
		if err != nil || !res.OK {
			t.Errorf("Apple security verify-cert failed for %q: err=%v out=%q", host, err, res.Output)
		}
	}

	// Confirm Apple's SSL policy engine rejects a mismatched hostname.
	if res, err := VerifyCert(r, leafPath, caPath, "wrong.local"); err == nil && res.OK {
		t.Errorf("Apple security verify-cert unexpectedly accepted wrong.local")
	}
}
