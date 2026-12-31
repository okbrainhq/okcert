package main

import (
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/okbrainhq/okcert/internal/cert"
	"github.com/okbrainhq/okcert/internal/trust"
)

func init() { commands["verify"] = runVerify }

func runVerify(args []string) error {
	f := flag.NewFlagSet("okcert verify", flag.ContinueOnError)
	caFlag := f.String("ca", "", "verify against this CA certificate `file` instead of the macOS trust store")
	host := f.String("host", "", "optional `hostname` or IP address to verify against SANs")
	f.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: okcert verify [flags] CERT_FILE

Verify a server certificate for browser compliance and trust.
Without --ca, checks against the macOS system trust store (the exact store
used by Safari and Chrome). With --ca, checks against that CA file only.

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
	if f.NArg() != 1 {
		return fmt.Errorf("want 1 certificate path, got %d", f.NArg())
	}
	certPath := f.Arg(0)

	raw, err := cert.ReadPublic(certPath, 1<<20)
	if err != nil {
		return err
	}
	leaf, err := cert.ParseCertPEM(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", certPath, err)
	}

	now := time.Now()
	if issues := cert.CheckBrowserCompliance(leaf, now); len(issues) > 0 {
		for _, msg := range issues {
			fmt.Fprintf(os.Stderr, "  compliance issue: %s\n", msg)
		}
		return fmt.Errorf("%s failed browser compliance checks", certPath)
	}

	var caCert *x509.Certificate
	if *caFlag != "" {
		caCert, _, err = cert.LoadCACert(*caFlag)
		if err != nil {
			return err
		}
	}
	if err := cert.VerifyLeaf(leaf, caCert, *host, now); err != nil {
		if *caFlag == "" {
			return fmt.Errorf("certificate is NOT trusted by this Mac (%v); trust the CA with \"okcert trust ca.crt\"", err)
		}
		return fmt.Errorf("x509 verification failed: %w", err)
	}

	if runtime.GOOS == "darwin" {
		res, err := trust.VerifyCert(trust.DefaultRunner(), certPath, *caFlag, *host)
		if err != nil {
			return fmt.Errorf("macOS Security.framework rejected certificate: %s (%w)", res.Output, err)
		}
	}

	target := "macOS trust store"
	if *caFlag != "" {
		target = *caFlag
	}
	hostNote := ""
	if *host != "" {
		hostNote = fmt.Sprintf(" for %s", *host)
	}
	fmt.Printf("OK: %s is valid and browser-compliant%s (verified against %s)\n", certPath, hostNote, target)
	return nil
}
