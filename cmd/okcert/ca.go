package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/okbrainhq/okcert/internal/cert"
	"github.com/okbrainhq/okcert/internal/trust"
)

const caUsage = `usage: okcert ca <command> [flags]

  init    [--dir DIR] [--name NAME] [--days N] [--force]
          Create a new browser-accepted local Root CA (ca.crt + ca.key).

  info    [--dir DIR]
          Show CA certificate details, fingerprint, and macOS trust status.

  export  [--dir DIR] [--out FILE]
          Export ONLY the public CA certificate (ca.crt) to copy to another Mac.

Default --dir is ~/.okcert. Keep ca.key private on the CA Mac; copy only ca.crt
to other Macs and run "okcert trust ca.crt" there.
`

func init() { commands["ca"] = runCA }

func runCA(args []string) error {
	if len(args) > 0 && slices.Contains([]string{"-h", "-help", "--help", "help"}, args[0]) {
		fmt.Print(caUsage)
		return nil
	}
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, caUsage)
		return errors.New("missing ca subcommand (init, info, export)")
	}
	sub := map[string]func([]string) error{
		"init":   caInit,
		"info":   caInfo,
		"export": caExport,
	}[args[0]]
	if sub == nil {
		fmt.Fprint(os.Stderr, caUsage)
		return fmt.Errorf("unknown ca subcommand %q", args[0])
	}
	err := sub(args[1:])
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

func caInit(args []string) error {
	f := flag.NewFlagSet("okcert ca init", flag.ContinueOnError)
	dirFlag := f.String("dir", "", "CA `directory` (default ~/.okcert)")
	name := f.String("name", cert.DefaultCACommonName, "CA `name` shown in Keychain Access")
	days := f.Int("days", cert.DefaultCADays, "CA lifetime in `days`")
	force := f.Bool("force", false, "overwrite an existing CA in --dir")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", f.Args())
	}
	dir, err := resolveCADir(*dirFlag)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	certPath := filepath.Join(dir, cert.CACertFileName)
	keyPath := filepath.Join(dir, cert.CAKeyFileName)
	if !*force {
		for _, p := range []string{certPath, keyPath} {
			ok, err := fileExists(p)
			if err != nil {
				return err
			}
			if ok {
				return fmt.Errorf("%s already exists (use --force to replace it, or --dir for a new CA)", p)
			}
		}
	}

	ca, err := cert.NewCA(*name, *days, time.Now())
	if err != nil {
		return err
	}
	if err := cert.SaveCA(dir, ca); err != nil {
		return err
	}

	fmt.Printf("Created local CA in %s\n", dir)
	fmt.Printf("  %-14s %s\n", "CA cert", certPath)
	fmt.Printf("  %-14s %s (mode 0600 — keep private!)\n", "CA key", keyPath)
	fmt.Printf("  %-14s %s\n", "Common Name", ca.Cert.Subject.CommonName)
	fmt.Printf("  %-14s %s\n", "Expires", ca.Cert.NotAfter.Format(time.DateOnly))
	fmt.Printf("  %-14s %s\n", "SHA-256", cert.FingerprintSHA256Colon(ca.Cert))
	fmt.Println()
	fmt.Println("Next steps:")
	fmt.Println("  1. Trust on this Mac:       okcert trust")
	fmt.Println("  2. Issue a server cert:     okcert issue --this-mac --out-dir ./certs")
	fmt.Println("  3. Copy ONLY ca.crt to Mac 2 and run: okcert trust ca.crt")
	return nil
}

func caInfo(args []string) error {
	f := flag.NewFlagSet("okcert ca info", flag.ContinueOnError)
	dirFlag := f.String("dir", "", "CA `directory` (default ~/.okcert)")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", f.Args())
	}
	dir, err := resolveCADir(*dirFlag)
	if err != nil {
		return err
	}
	certPath := filepath.Join(dir, cert.CACertFileName)
	keyPath := filepath.Join(dir, cert.CAKeyFileName)

	caCert, _, err := cert.LoadCACert(certPath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("no CA found in %s: run \"okcert ca init\" first", dir)
		}
		return err
	}

	keyStatus := "missing"
	if st, err := os.Lstat(keyPath); err == nil {
		keyStatus = fmt.Sprintf("present (mode %04o)", st.Mode().Perm())
		if st.Mode().Perm()&0o077 != 0 {
			keyStatus += " WARNING: too open, run chmod 600"
		}
	}
	trusted, _ := trust.IsTrusted(trust.DefaultRunner(), certPath)
	trustStatus := "not trusted in macOS Keychain"
	if trusted {
		trustStatus = "trusted in macOS Keychain"
	}

	fmt.Printf("CA directory: %s\n", dir)
	fmt.Printf("  %-14s %s\n", "CA cert", certPath)
	fmt.Printf("  %-14s %s (%s)\n", "CA key", keyPath, keyStatus)
	fmt.Printf("  %-14s %s\n", "Common Name", caCert.Subject.CommonName)
	fmt.Printf("  %-14s %s\n", "Serial", cert.SerialHex(caCert))
	fmt.Printf("  %-14s %s .. %s\n", "Valid", caCert.NotBefore.Format(time.DateOnly), caCert.NotAfter.Format(time.DateOnly))
	fmt.Printf("  %-14s %s\n", "SHA-256", cert.FingerprintSHA256Colon(caCert))
	fmt.Printf("  %-14s %s\n", "macOS trust", trustStatus)
	return nil
}

func caExport(args []string) error {
	f := flag.NewFlagSet("okcert ca export", flag.ContinueOnError)
	dirFlag := f.String("dir", "", "CA `directory` (default ~/.okcert)")
	out := f.String("out", "", "write public CA certificate to `file` instead of stdout")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", f.Args())
	}
	dir, err := resolveCADir(*dirFlag)
	if err != nil {
		return err
	}
	certPath := filepath.Join(dir, cert.CACertFileName)
	caCert, pemData, err := cert.LoadCACert(certPath)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("no CA found in %s: run \"okcert ca init\" first", dir)
		}
		return err
	}
	if *out == "" {
		_, err = os.Stdout.Write(pemData)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		return err
	}
	if err := cert.WritePublic(*out, pemData); err != nil {
		return err
	}
	fmt.Printf("Exported public CA certificate to %s\n", *out)
	fmt.Printf("  %-14s %s\n", "SHA-256", cert.FingerprintSHA256Colon(caCert))
	fmt.Printf("Copy %s to your other Mac and run:\n  okcert trust %s\n", *out, filepath.Base(*out))
	return nil
}
