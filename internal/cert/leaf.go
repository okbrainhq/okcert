package cert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// Leaf holds an issued TLS server certificate and its private key.
type Leaf struct {
	Cert    *x509.Certificate
	CertPEM []byte
	Key     crypto.Signer
	KeyPEM  []byte
}

// IssueServer creates a browser-accepted TLS server certificate signed by ca
// for the given DNS names and/or IP addresses.
func (ca *CA) IssueServer(sans SANs, days int, now time.Time) (*Leaf, error) {
	if sans.Empty() {
		return nil, errors.New("at least one hostname or IP address is required")
	}
	if days < 1 || days > MaxLeafDays {
		return nil, fmt.Errorf("server certificate lifetime must be between 1 and %d days (Apple/macOS limit), got %d", MaxLeafDays, days)
	}
	if now.After(ca.Cert.NotAfter) {
		return nil, fmt.Errorf("CA certificate expired on %s", ca.Cert.NotAfter.Format(time.RFC3339))
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate server key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	ski, err := subjectKeyID(&key.PublicKey)
	if err != nil {
		return nil, err
	}

	notBefore := now.UTC().Add(-skewBack).Truncate(time.Second)
	if notBefore.Before(ca.Cert.NotBefore) {
		notBefore = ca.Cert.NotBefore
	}
	notAfter := notBefore.Add(time.Duration(days) * 24 * time.Hour).Truncate(time.Second)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	if !notAfter.After(notBefore) {
		return nil, errors.New("CA certificate does not have enough remaining validity to issue a server certificate")
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   sans.Primary(),
			Organization: []string{"okcert"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              sans.DNSNames,
		IPAddresses:           sans.IPAddresses,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ca.Cert.SubjectKeyId,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, fmt.Errorf("sign server certificate: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse server certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal server key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	return &Leaf{
		Cert:    parsed,
		CertPEM: certPEM,
		Key:     key,
		KeyPEM:  keyPEM,
	}, nil
}

// SaveLeaf writes certPath (0644) and keyPath (0600) atomically.
func SaveLeaf(certPath, keyPath string, leaf *Leaf) error {
	if err := WriteSecret(keyPath, leaf.KeyPEM); err != nil {
		return err
	}
	if err := WritePublic(certPath, leaf.CertPEM); err != nil {
		return err
	}
	return nil
}

// CheckBrowserCompliance checks that a server certificate satisfies modern
// browser and Apple/macOS TLS requirements.
func CheckBrowserCompliance(c *x509.Certificate, at time.Time) []string {
	var issues []string
	if c.IsCA {
		issues = append(issues, "certificate is a CA, not a server leaf certificate")
	}
	if at.Before(c.NotBefore) {
		issues = append(issues, fmt.Sprintf("certificate is not valid until %s", c.NotBefore.Format(time.RFC3339)))
	}
	if at.After(c.NotAfter) {
		issues = append(issues, fmt.Sprintf("certificate expired on %s", c.NotAfter.Format(time.RFC3339)))
	}
	maxDur := time.Duration(MaxLeafDays) * 24 * time.Hour
	if c.NotAfter.Sub(c.NotBefore) > maxDur {
		issues = append(issues, fmt.Sprintf("validity period (%d days) exceeds macOS/Safari 825-day maximum", int(c.NotAfter.Sub(c.NotBefore)/(24*time.Hour))))
	}
	if len(c.DNSNames) == 0 && len(c.IPAddresses) == 0 {
		issues = append(issues, "missing Subject Alternative Names (browsers ignore CommonName)")
	}
	hasServerAuth := false
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth {
			hasServerAuth = true
			break
		}
	}
	if !hasServerAuth {
		issues = append(issues, "missing ExtKeyUsageServerAuth (required by macOS/Safari)")
	}
	return issues
}

// VerifyLeaf verifies leaf against caCert (if non-nil) or the system cert pool,
// and optionally checks host (DNS name or IP).
func VerifyLeaf(leaf, caCert *x509.Certificate, host string, at time.Time) error {
	var roots *x509.CertPool
	if caCert != nil {
		roots = x509.NewCertPool()
		roots.AddCert(caCert)
	}
	opts := x509.VerifyOptions{
		Roots:       roots, // nil uses system roots
		DNSName:     host,
		CurrentTime: at,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	_, err := leaf.Verify(opts)
	return err
}
