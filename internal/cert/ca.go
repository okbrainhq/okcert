package cert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultCACommonName is the default display name in macOS Keychain Access.
	DefaultCACommonName = "okcert Local CA"
	// DefaultCADays is the default Root CA lifetime (10 years).
	DefaultCADays = 3650
	// DefaultLeafDays is the default server certificate lifetime (397 days,
	// safely within both Apple's 825-day private CA limit and 398-day public limit).
	DefaultLeafDays = 397
	// MaxLeafDays is the maximum server certificate lifetime accepted by macOS
	// and Safari (Apple HT210176: 825 days).
	MaxLeafDays = 825

	// CACertFileName and CAKeyFileName are the filenames stored inside the CA dir.
	CACertFileName = "ca.crt"
	CAKeyFileName  = "ca.key"

	maxPEMSize = 1 << 20 // 1 MiB
	skewBack   = 5 * time.Minute
)

// CA holds a Root Certificate Authority certificate and private key.
type CA struct {
	Cert    *x509.Certificate
	CertPEM []byte
	Key     crypto.Signer
	KeyPEM  []byte
}

// NewCA generates a fresh ECDSA P-384 Root CA certificate accepted by macOS,
// Safari, Chrome, Edge, Firefox, and standard TLS stacks.
func NewCA(commonName string, days int, now time.Time) (*CA, error) {
	name := strings.TrimSpace(commonName)
	if name == "" {
		name = DefaultCACommonName
	}
	if days < 1 || days > 36500 {
		return nil, fmt.Errorf("CA lifetime must be between 1 and 36500 days, got %d", days)
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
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
	notAfter := now.UTC().Add(time.Duration(days) * 24 * time.Hour).Truncate(time.Second)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   name,
			Organization: []string{"okcert"},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create CA certificate: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	return &CA{
		Cert:    parsed,
		CertPEM: certPEM,
		Key:     key,
		KeyPEM:  keyPEM,
	}, nil
}

// SaveCA writes ca.key (0600) and ca.crt (0644) atomically into dir.
func SaveCA(dir string, ca *CA) error {
	if err := WriteSecret(filepath.Join(dir, CAKeyFileName), ca.KeyPEM); err != nil {
		return err
	}
	if err := WritePublic(filepath.Join(dir, CACertFileName), ca.CertPEM); err != nil {
		return err
	}
	return nil
}

// LoadCA loads ca.crt and ca.key from dir and verifies they match.
func LoadCA(dir string) (*CA, error) {
	certPath := filepath.Join(dir, CACertFileName)
	keyPath := filepath.Join(dir, CAKeyFileName)

	certPEM, err := ReadPublic(certPath, maxPEMSize)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", certPath, err)
	}
	if err := ValidateCACert(parsed); err != nil {
		return nil, fmt.Errorf("%s: %w", certPath, err)
	}
	keyPEM, err := ReadSecret(keyPath, maxPEMSize)
	if err != nil {
		return nil, err
	}
	signer, err := ParsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", keyPath, err)
	}
	if !publicKeysEqual(parsed.PublicKey, signer.Public()) {
		return nil, fmt.Errorf("%s does not match public key in %s", keyPath, certPath)
	}
	return &CA{
		Cert:    parsed,
		CertPEM: certPEM,
		Key:     signer,
		KeyPEM:  keyPEM,
	}, nil
}

// LoadCACert loads only the public CA certificate file and validates it is a CA.
func LoadCACert(path string) (*x509.Certificate, []byte, error) {
	data, err := ReadPublic(path, maxPEMSize)
	if err != nil {
		return nil, nil, err
	}
	c, err := ParseCertPEM(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := ValidateCACert(c); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, data, nil
}

// ValidateCACert verifies that c is a self-signed X.509 CA certificate.
func ValidateCACert(c *x509.Certificate) error {
	if !c.BasicConstraintsValid || !c.IsCA {
		return errors.New("not a CA certificate (IsCA is false)")
	}
	if c.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("CA certificate missing KeyUsageCertSign")
	}
	if err := c.CheckSignatureFrom(c); err != nil {
		return fmt.Errorf("CA certificate is not validly self-signed: %w", err)
	}
	return nil
}

// ParseCertPEM parses the first CERTIFICATE PEM block from data.
func ParseCertPEM(data []byte) (*x509.Certificate, error) {
	rest := data
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("no PEM CERTIFICATE block found")
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
		if strings.Contains(block.Type, "PRIVATE KEY") {
			return nil, errors.New("file contains a private key, expected a certificate")
		}
		rest = next
	}
}

// ParseCertAny parses a certificate from either PEM or raw DER bytes and
// returns both the parsed certificate and canonical PEM bytes.
func ParseCertAny(data []byte) (*x509.Certificate, []byte, error) {
	if c, err := ParseCertPEM(data); err == nil {
		return c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), nil
	} else if strings.Contains(err.Error(), "private key") {
		return nil, nil, err
	}
	if c, err := x509.ParseCertificate(data); err == nil {
		return c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), nil
	}
	return nil, nil, errors.New("file is not a valid PEM or DER X.509 certificate")
}

// ParsePrivateKeyPEM parses a PKCS#8 or EC/RSA private key PEM block.
func ParsePrivateKeyPEM(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM private key block found")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if s, ok := key.(crypto.Signer); ok {
			return s, nil
		}
		return nil, errors.New("unsupported PKCS#8 private key type")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("unsupported or invalid private key format")
}

// FingerprintSHA256 returns the lowercase hex SHA-256 hash of the certificate DER.
func FingerprintSHA256(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// FingerprintSHA256Colon returns uppercase colon-separated SHA-256 for display.
func FingerprintSHA256Colon(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

// SerialHex returns the certificate serial as lowercase hex.
func SerialHex(c *x509.Certificate) string {
	return fmt.Sprintf("%x", c.SerialNumber)
}

func randomSerial() (*big.Int, error) {
	// 128-bit positive random serial number (RFC 5280 requires positive <= 20 octets).
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	for {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, fmt.Errorf("generate serial: %w", err)
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
}

func subjectKeyID(pub any) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	sum := sha256.Sum256(spki)
	return sum[:20], nil
}

func publicKeysEqual(a, b any) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	if eq, ok := a.(equaler); ok {
		return eq.Equal(b)
	}
	return false
}
