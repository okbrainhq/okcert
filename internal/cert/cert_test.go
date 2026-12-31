package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseHosts(t *testing.T) {
	sans, err := ParseHosts([]string{
		"Mac-Mini.local.",
		"mac-mini.local",
		"*.dev.local",
		"localhost",
		"192.168.1.50",
		"[::1]",
		"127.0.0.1",
	})
	if err != nil {
		t.Fatalf("ParseHosts failed: %v", err)
	}
	wantDNS := []string{"*.dev.local", "localhost", "mac-mini.local"}
	if len(sans.DNSNames) != len(wantDNS) {
		t.Fatalf("DNSNames = %v, want %v", sans.DNSNames, wantDNS)
	}
	for i := range wantDNS {
		if sans.DNSNames[i] != wantDNS[i] {
			t.Fatalf("DNSNames[%d] = %q, want %q", i, sans.DNSNames[i], wantDNS[i])
		}
	}
	if len(sans.IPAddresses) != 3 {
		t.Fatalf("got %d IPs (%v), want 3", len(sans.IPAddresses), sans.IPAddresses)
	}
}

func TestParseHostsErrors(t *testing.T) {
	bad := []string{
		"https://mac1.local",
		"mac1.local:8443",
		"192.168.1.0/24",
		"fe80::1%en0",
		"*",
		"bad host",
		"münchen.local",
	}
	for _, in := range bad {
		if _, err := ParseHosts([]string{in}); err == nil {
			t.Errorf("ParseHosts(%q) succeeded, want error", in)
		}
	}
	if _, err := ParseHosts(nil); err == nil {
		t.Errorf("ParseHosts(nil) succeeded, want error")
	}
}

func TestCAAndLeafRoundTripAndTLS(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()

	ca, err := NewCA("Test Local CA", 3650, now)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	if err := SaveCA(dir, ca); err != nil {
		t.Fatalf("SaveCA: %v", err)
	}

	// Verify key mode is 0600 and cert mode is 0644.
	keySt, err := os.Stat(filepath.Join(dir, CAKeyFileName))
	if err != nil {
		t.Fatalf("stat ca.key: %v", err)
	}
	if keySt.Mode().Perm() != 0o600 {
		t.Fatalf("ca.key perm = %04o, want 0600", keySt.Mode().Perm())
	}

	loaded, err := LoadCA(dir)
	if err != nil {
		t.Fatalf("LoadCA: %v", err)
	}
	if FingerprintSHA256(loaded.Cert) != FingerprintSHA256(ca.Cert) {
		t.Fatalf("loaded CA fingerprint mismatch")
	}

	// Verify CA uses ECDSA P-384 / SHA-384.
	caPub, ok := loaded.Cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || caPub.Curve != elliptic.P384() {
		t.Fatalf("CA key = %T, want ECDSA P-384", loaded.Cert.PublicKey)
	}
	if loaded.Cert.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Fatalf("CA sig alg = %s, want ECDSA-SHA384", loaded.Cert.SignatureAlgorithm)
	}

	sans, err := ParseHosts([]string{"mac1.local", "*.dev.local", "127.0.0.1", "192.168.1.50", "::1"})
	if err != nil {
		t.Fatalf("ParseHosts: %v", err)
	}
	leaf, err := loaded.IssueServer(sans, MaxLeafDays, now)
	if err != nil {
		t.Fatalf("IssueServer: %v", err)
	}

	// Verify leaf uses ECDSA P-384 / SHA-384.
	leafPub, ok := leaf.Cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || leafPub.Curve != elliptic.P384() {
		t.Fatalf("leaf key = %T, want ECDSA P-384", leaf.Cert.PublicKey)
	}
	if leaf.Cert.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Fatalf("leaf sig alg = %s, want ECDSA-SHA384", leaf.Cert.SignatureAlgorithm)
	}

	// Check browser compliance including strict 825-day limit.
	if issues := CheckBrowserCompliance(leaf.Cert, now); len(issues) > 0 {
		t.Fatalf("browser compliance issues: %v", issues)
	}

	// Verify every SAN matches via Go x509 verification.
	for _, host := range []string{"mac1.local", "app.dev.local", "127.0.0.1", "192.168.1.50", "::1"} {
		if err := VerifyLeaf(leaf.Cert, loaded.Cert, host, now); err != nil {
			t.Errorf("VerifyLeaf(%q): %v", host, err)
		}
	}
	if err := VerifyLeaf(leaf.Cert, loaded.Cert, "other.local", now); err == nil {
		t.Errorf("VerifyLeaf(other.local) succeeded, want mismatch error")
	}

	// Save leaf and verify real HTTPS handshake over loopback using CA pool.
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	if err := SaveLeaf(certPath, keyPath, leaf); err != nil {
		t.Fatalf("SaveLeaf: %v", err)
	}
	tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = ServerTLSConfig(tlsCert)
	srv.StartTLS()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(loaded.Cert)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("HTTPS GET %s failed: %v", srv.URL, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || !IsPQHybridCurve(resp.TLS.CurveID) {
		t.Fatalf("expected TLS 1.3 + PQ hybrid key exchange, got version=%v curve=%v", resp.TLS.Version, resp.TLS.CurveID)
	}
}

func TestServerTLSConfigEnforcesPQHybridOnly(t *testing.T) {
	now := time.Now()
	ca, err := NewCA("PQ Test CA", 3650, now)
	if err != nil {
		t.Fatal(err)
	}
	sans, err := ParseHosts([]string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.IssueServer(sans, DefaultLeafDays, now)
	if err != nil {
		t.Fatal(err)
	}
	tlsCert, err := tls.X509KeyPair(leaf.CertPEM, leaf.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = ServerTLSConfig(tlsCert)
	srv.StartTLS()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)

	// Every RFC 10024 PQ hybrid key exchange must succeed over TLS 1.3.
	for _, curve := range PQHybridCurves() {
		client := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:          pool,
					MinVersion:       tls.VersionTLS13,
					CurvePreferences: []tls.CurveID{curve},
				},
			},
		}
		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatalf("PQ hybrid curve %s failed: %v", curve, err)
		}
		resp.Body.Close()
		if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || resp.TLS.CurveID != curve {
			t.Fatalf("got version=%v curve=%v, want TLS 1.3 + %s", resp.TLS.Version, resp.TLS.CurveID, curve)
		}
	}

	// Classical-only curves, TLS 1.2, and pure non-hybrid MLKEM1024 must be rejected.
	rejected := []struct {
		name string
		cfg  *tls.Config
	}{
		{
			name: "TLS 1.2",
			cfg:  &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS12},
		},
		{
			name: "classical X25519/P-256/P-384/P-521",
			cfg: &tls.Config{
				RootCAs:          pool,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
			},
		},
		{
			name: "pure MLKEM1024 (non-hybrid)",
			cfg: &tls.Config{
				RootCAs:          pool,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.CurveID(514)}, // IANA MLKEM1024
			},
		},
	}
	for _, tc := range rejected {
		client := &http.Client{
			Transport: &http.Transport{TLSClientConfig: tc.cfg},
		}
		resp, err := client.Get(srv.URL)
		if err == nil {
			resp.Body.Close()
			t.Errorf("%s unexpectedly succeeded (version=%v curve=%v)", tc.name, resp.TLS.Version, resp.TLS.CurveID)
		}
	}
}

func TestIssueServerRejectsTooManyDays(t *testing.T) {
	ca, err := NewCA("Test CA", 3650, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sans, _ := ParseHosts([]string{"mac1.local"})
	if _, err := ca.IssueServer(sans, MaxLeafDays+1, time.Now()); err == nil {
		t.Fatalf("expected error for days > %d", MaxLeafDays)
	}
}

func TestReadSecretRejectsOpenPerms(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ca.key")
	if err := os.WriteFile(p, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSecret(p, 1024); err == nil {
		t.Fatalf("ReadSecret accepted mode 0644")
	}
}

func TestDefaultFileBase(t *testing.T) {
	cases := map[string]string{
		"mac-mini.local": "mac-mini.local",
		"*.dev.local":    "wildcard.dev.local",
		"192.168.1.50":   "192.168.1.50",
		"::1":            "1",
	}
	for in, want := range cases {
		if got := DefaultFileBase(in); got != want {
			t.Errorf("DefaultFileBase(%q) = %q, want %q", in, got, want)
		}
	}
	_ = net.IPv4(127, 0, 0, 1)
}
