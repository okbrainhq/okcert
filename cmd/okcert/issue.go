package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/okbrainhq/okcert/internal/cert"
)

func init() { commands["issue"] = runIssue }

func runIssue(args []string) error {
	f := flag.NewFlagSet("okcert issue", flag.ContinueOnError)
	dirFlag := f.String("dir", "", "CA `directory` (default ~/.okcert)")
	outDir := f.String("out-dir", ".", "directory to write <name>.crt and <name>.key")
	certOut := f.String("cert", "", "explicit output `path` for the certificate PEM")
	keyOut := f.String("key", "", "explicit output `path` for the private key PEM")
	nameFlag := f.String("name", "", "base `filename` for .crt and .key (default: first host/IP)")
	days := f.Int("days", cert.DefaultLeafDays, fmt.Sprintf("certificate lifetime in `days` (1..%d)", cert.MaxLeafDays))
	thisMac := f.Bool("this-mac", false, "include this Mac's .local hostname, localhost, and active LAN IPv4 addresses")
	force := f.Bool("force", false, "overwrite existing certificate/key files")
	f.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: okcert issue [flags] [HOST|IP ...]

Issue a browser-accepted TLS server certificate signed by your local CA.
Examples:
  okcert issue mac-mini.local 192.168.1.50 --out-dir ./certs
  okcert issue --this-mac --out-dir ./certs
  okcert issue --this-mac dev.local '*.dev.local' --out-dir ./certs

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

	var hosts []string
	if *thisMac {
		hosts = append(hosts, cert.DetectLocalHosts()...)
	}
	hosts = append(hosts, f.Args()...)
	if len(hosts) == 0 {
		return errors.New("provide at least one hostname/IP or pass --this-mac")
	}

	sans, err := cert.ParseHosts(hosts)
	if err != nil {
		return err
	}

	caDir, err := resolveCADir(*dirFlag)
	if err != nil {
		return err
	}
	ca, err := cert.LoadCA(caDir)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("no CA found in %s: run \"okcert ca init\" first", caDir)
		}
		return err
	}

	if (*certOut != "") != (*keyOut != "") {
		return errors.New("--cert and --key must be set together")
	}
	certPath, keyPath := *certOut, *keyOut
	if certPath == "" {
		base := *nameFlag
		if base == "" {
			// Prefer the first user-supplied host or detected .local hostname.
			primary := sans.Primary()
			if len(hosts) > 0 {
				primary = hosts[0]
			}
			base = cert.DefaultFileBase(primary)
		}
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			return err
		}
		certPath = filepath.Join(*outDir, base+".crt")
		keyPath = filepath.Join(*outDir, base+".key")
	} else {
		if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
			return err
		}
	}

	if !*force {
		for _, p := range []string{certPath, keyPath} {
			ok, err := fileExists(p)
			if err != nil {
				return err
			}
			if ok {
				return fmt.Errorf("%s already exists (pass --force to overwrite)", p)
			}
		}
	}

	leaf, err := ca.IssueServer(sans, *days, time.Now())
	if err != nil {
		return err
	}
	if err := cert.SaveLeaf(certPath, keyPath, leaf); err != nil {
		return err
	}

	fmt.Printf("Issued server certificate:\n")
	fmt.Printf("  %-14s %s\n", "Cert", certPath)
	fmt.Printf("  %-14s %s (mode 0600)\n", "Key", keyPath)
	if len(leaf.Cert.DNSNames) > 0 {
		fmt.Printf("  %-14s %s\n", "DNS SANs", strings.Join(leaf.Cert.DNSNames, ", "))
	}
	if len(leaf.Cert.IPAddresses) > 0 {
		ips := make([]string, len(leaf.Cert.IPAddresses))
		for i, ip := range leaf.Cert.IPAddresses {
			ips[i] = ip.String()
		}
		fmt.Printf("  %-14s %s\n", "IP SANs", strings.Join(ips, ", "))
	}
	fmt.Printf("  %-14s %s\n", "Expires", leaf.Cert.NotAfter.Format(time.DateOnly))
	fmt.Printf("  %-14s %s\n", "SHA-256", cert.FingerprintSHA256Colon(leaf.Cert))
	return nil
}
