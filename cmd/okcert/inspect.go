package main

import (
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/okbrainhq/okcert/internal/cert"
)

func init() { commands["inspect"] = runInspect }

func runInspect(args []string) error {
	f := flag.NewFlagSet("okcert inspect", flag.ContinueOnError)
	f.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: okcert inspect CERT_FILE\n\nDisplay details of a PEM certificate (CA or server certificate).\n")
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
	data, err := cert.ReadPublic(f.Arg(0), 1<<20)
	if err != nil {
		return err
	}
	c, err := cert.ParseCertPEM(data)
	if err != nil {
		return err
	}

	kind := "Server / Leaf Certificate"
	if c.IsCA {
		kind = "Root CA Certificate"
	}
	now := time.Now()
	status := fmt.Sprintf("%d days remaining", int(time.Until(c.NotAfter)/(24*time.Hour)))
	if now.Before(c.NotBefore) {
		status = "NOT YET VALID"
	} else if now.After(c.NotAfter) {
		status = "EXPIRED"
	}

	fmt.Printf("  %-14s %s\n", "Type", kind)
	fmt.Printf("  %-14s %s\n", "Subject", c.Subject.String())
	fmt.Printf("  %-14s %s\n", "Issuer", c.Issuer.String())
	fmt.Printf("  %-14s %s\n", "Serial", cert.SerialHex(c))
	alg := c.PublicKeyAlgorithm.String()
	if ecPub, ok := c.PublicKey.(*ecdsa.PublicKey); ok {
		alg = fmt.Sprintf("ECDSA %s", ecPub.Curve.Params().Name)
	}
	fmt.Printf("  %-14s %s\n", "Algorithm", fmt.Sprintf("%s (%s)", alg, c.SignatureAlgorithm))
	fmt.Printf("  %-14s %s\n", "Not Before", c.NotBefore.Format(time.RFC3339))
	fmt.Printf("  %-14s %s (%s)\n", "Not After", c.NotAfter.Format(time.RFC3339), status)
	if len(c.DNSNames) > 0 {
		fmt.Printf("  %-14s %s\n", "DNS SANs", strings.Join(c.DNSNames, ", "))
	}
	if len(c.IPAddresses) > 0 {
		ips := make([]string, len(c.IPAddresses))
		for i, ip := range c.IPAddresses {
			ips[i] = ip.String()
		}
		fmt.Printf("  %-14s %s\n", "IP SANs", strings.Join(ips, ", "))
	}
	if len(c.ExtKeyUsage) > 0 {
		ekus := make([]string, 0, len(c.ExtKeyUsage))
		for _, u := range c.ExtKeyUsage {
			switch u {
			case x509.ExtKeyUsageServerAuth:
				ekus = append(ekus, "ServerAuth")
			case x509.ExtKeyUsageClientAuth:
				ekus = append(ekus, "ClientAuth")
			default:
				ekus = append(ekus, fmt.Sprintf("ExtKeyUsage(%d)", u))
			}
		}
		fmt.Printf("  %-14s %s\n", "Ext Key Usage", strings.Join(ekus, ", "))
	}
	fmt.Printf("  %-14s %s\n", "SHA-256", cert.FingerprintSHA256Colon(c))
	return nil
}
