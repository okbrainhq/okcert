package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/okbrainhq/okcert/internal/cert"
	"github.com/okbrainhq/okcert/internal/trust"
)

func init() {
	commands["trust"] = runTrust
	commands["untrust"] = runUntrust
}

func runTrust(args []string) error {
	f := flag.NewFlagSet("okcert trust", flag.ContinueOnError)
	dirFlag := f.String("dir", "", "CA `directory` when no CA_CERT_FILE is given (default ~/.okcert)")
	userScope := f.Bool("user", false, "install into the current user's login keychain instead of System Keychain (no sudo)")
	f.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: okcert trust [flags] [CA_CERT_FILE]

Install and trust a Root CA certificate in the macOS Keychain so Safari, Chrome,
Edge, Firefox, and curl accept HTTPS certificates signed by it.

Examples:
  okcert trust                 # on Mac 1: trusts ~/.okcert/ca.crt
  okcert trust okcert-ca.crt   # on Mac 2: trusts the ca.crt copied from Mac 1

flags:
`)
		f.PrintDefaults()
	}
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() > 1 {
		return fmt.Errorf("want at most 1 CA certificate path, got %d", f.NArg())
	}
	certPath, err := resolveCACertArg(*dirFlag, f.Args())
	if err != nil {
		return err
	}
	caCert, _, err := cert.LoadCACert(certPath)
	if err != nil {
		return err
	}
	if time.Now().After(caCert.NotAfter) {
		return fmt.Errorf("%s expired on %s", certPath, caCert.NotAfter.Format(time.DateOnly))
	}

	scope := trust.ScopeSystem
	if *userScope {
		scope = trust.ScopeUser
	}
	if err := trust.Install(trust.DefaultRunner(), certPath, scope, os.Stdout); err != nil {
		return err
	}
	fmt.Printf("\nTrusted CA %q in macOS (%s keychain).\n", caCert.Subject.CommonName, scope)
	fmt.Printf("  %-14s %s\n", "SHA-256", cert.FingerprintSHA256Colon(caCert))
	fmt.Println("If a browser tab already showed a certificate error, restart the browser.")
	return nil
}

func runUntrust(args []string) error {
	f := flag.NewFlagSet("okcert untrust", flag.ContinueOnError)
	dirFlag := f.String("dir", "", "CA `directory` when no CA_CERT_FILE is given (default ~/.okcert)")
	userScope := f.Bool("user", false, "remove from the current user's login keychain instead of System Keychain")
	f.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: okcert untrust [flags] [CA_CERT_FILE]

Remove a Root CA certificate and its trust settings from the macOS Keychain.

flags:
`)
		f.PrintDefaults()
	}
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() > 1 {
		return fmt.Errorf("want at most 1 CA certificate path, got %d", f.NArg())
	}
	certPath, err := resolveCACertArg(*dirFlag, f.Args())
	if err != nil {
		return err
	}
	caCert, _, err := cert.LoadCACert(certPath)
	if err != nil {
		return err
	}

	scope := trust.ScopeSystem
	if *userScope {
		scope = trust.ScopeUser
	}
	if err := trust.Remove(trust.DefaultRunner(), certPath, caCert, scope, os.Stdout); err != nil {
		return err
	}
	fmt.Printf("\nRemoved CA %q from macOS (%s keychain).\n", caCert.Subject.CommonName, scope)
	return nil
}

func resolveCACertArg(dirFlag string, pos []string) (string, error) {
	if len(pos) == 1 {
		return pos[0], nil
	}
	dir, err := resolveCADir(dirFlag)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, cert.CACertFileName), nil
}
