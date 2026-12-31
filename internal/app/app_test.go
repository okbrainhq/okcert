package app

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/okbrainhq/okcert/internal/cert"
	"github.com/okbrainhq/okcert/web"
)

// fakeTrustRunner simulates macOS Keychain trust state purely in memory.
type fakeTrustRunner struct {
	mu       sync.Mutex
	trusted  map[string]bool
	failNext error
}

func newFakeTrustRunner() *fakeTrustRunner {
	return &fakeTrustRunner{trusted: map[string]bool{}}
}

func (f *fakeTrustRunner) setTrusted(certPath string, trusted bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if trusted {
		f.trusted[certPath] = true
	} else {
		delete(f.trusted, certPath)
	}
}

func (f *fakeTrustRunner) RunInteractive(name string, args ...string) error {
	return nil
}

func (f *fakeTrustRunner) RunCapture(name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext != nil {
		err := f.failNext
		f.failNext = nil
		return []byte("execution error: User canceled. (-128)"), err
	}
	// Simulated security verify-cert -c <path> -l -L
	if name == "security" && len(args) >= 3 && args[0] == "verify-cert" && args[1] == "-c" {
		if f.trusted[args[2]] {
			return []byte("...certificate verification successful."), nil
		}
		return []byte("CSSMERR_TP_NOT_TRUSTED"), errors.New("not trusted")
	}
	// Simulated osascript install / remove
	if name == "/usr/bin/osascript" && len(args) >= 4 {
		script := args[1]
		if strings.Contains(script, "add-trusted-cert") {
			certPath := args[len(args)-1]
			f.trusted[certPath] = true
			return nil, nil
		}
		if strings.Contains(script, "delete-certificate") {
			certPath := args[len(args)-2]
			delete(f.trusted, certPath)
			return nil, nil
		}
	}
	// Direct /usr/bin/security (e.g., if running as root)
	if name == "/usr/bin/security" && len(args) >= 2 {
		switch args[0] {
		case "add-trusted-cert":
			f.trusted[args[len(args)-1]] = true
		case "remove-trusted-cert":
			delete(f.trusted, args[len(args)-1])
		}
	}
	return nil, nil
}

type fakeAutostart struct {
	mu      sync.Mutex
	enabled bool
	args    []string
}

func (f *fakeAutostart) Supported() bool   { return true }
func (f *fakeAutostart) PlistPath() string { return "/tmp/fake.plist" }
func (f *fakeAutostart) IsEnabled() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.enabled
}
func (f *fakeAutostart) SetEnabled(enabled bool, programArgs []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enabled = enabled
	f.args = append([]string(nil), programArgs...)
	return nil
}

func TestNormalizeTarget(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantURL string
		wantErr bool
	}{
		{"prodbox.local:3000", "prodbox.local:3000", "http://prodbox.local:3000", false},
		{"127.0.0.1:8080", "127.0.0.1:8080", "http://127.0.0.1:8080", false},
		{"http://localhost:3000", "http://localhost:3000", "http://localhost:3000", false},
		{"https://upstream.local:8443", "https://upstream.local:8443", "https://upstream.local:8443", false},
		{"", "", "", true},
		{"prodbox.local", "", "", true},
		{"prodbox.local:99999", "", "", true},
		{"ftp://host:21", "", "", true},
	}
	for _, tc := range tests {
		disp, u, err := NormalizeTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeTarget(%q) succeeded (%q), want error", tc.in, disp)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeTarget(%q) error = %v", tc.in, err)
			continue
		}
		if disp != tc.want || u.String() != tc.wantURL {
			t.Errorf("NormalizeTarget(%q) = (%q, %q), want (%q, %q)", tc.in, disp, u.String(), tc.want, tc.wantURL)
		}
	}
}

func TestServerModeEndToEndFlow(t *testing.T) {
	// Start a mock upstream HTTP web server (simulating e.g. prodbox.local:3000).
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-Proto") != "https" {
			t.Errorf("missing X-Forwarded-Proto=https header, got %q", r.Header.Get("X-Forwarded-Proto"))
		}
		w.Header().Set("X-Backend", "ok")
		_, _ = w.Write([]byte("hello from upstream"))
	}))
	defer upstream.Close()
	upstreamHostPort := strings.TrimPrefix(upstream.URL, "http://")

	dir := t.TempDir()
	tr := newFakeTrustRunner()
	auto := &fakeAutostart{}

	a, err := New(Options{
		Dir:         dir,
		Port:        4791,
		Version:     "test",
		Assets:      web.Files,
		LaunchExec:  "/Applications/OkCert.app/Contents/MacOS/OkCert",
		TrustRunner: tr,
		Autostart:   auto,
		ProxyBind:   "127.0.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	srv := newServer(a, 4791)

	doReq := func(method, path string, body any, withToken bool) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Host = "127.0.0.1:4791"
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", "http://127.0.0.1:4791")
			if withToken {
				req.Header.Set(tokenHeader, srv.token)
			}
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// 1. Check security: CSRF token required for POST, bad Host rejected.
	if rec := doReq(http.MethodPost, "/api/ca/init", map[string]any{}, false); rec.Code != http.StatusForbidden {
		t.Fatalf("POST without token status = %d, want 403", rec.Code)
	}
	badHostReq := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	badHostReq.Host = "evil.example:4791"
	badRec := httptest.NewRecorder()
	srv.ServeHTTP(badRec, badHostReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("GET with foreign Host status = %d, want 403", badRec.Code)
	}

	// 2. Check index.html injects the CSRF token.
	idxRec := doReq(http.MethodGet, "/", nil, false)
	if idxRec.Code != http.StatusOK || !strings.Contains(idxRec.Body.String(), srv.token) {
		t.Fatalf("GET / status=%d, expected injected CSRF token", idxRec.Code)
	}

	// 3. Step 1: Initialize CA (returns CLI trust command until trusted in Keychain).
	initRec := doReq(http.MethodPost, "/api/ca/init", map[string]any{"force": false}, true)
	if initRec.Code != http.StatusOK {
		t.Fatalf("POST /api/ca/init failed: %d %s", initRec.Code, initRec.Body.String())
	}
	var st StateSnapshot
	if err := json.Unmarshal(initRec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.CA.Initialized || st.CA.Trusted || st.CA.Done || st.CA.CertPath == "" {
		t.Fatalf("expected CA initialized+untrusted with CertPath, got %+v", st.CA)
	}
	if runtime.GOOS == "darwin" && !strings.Contains(st.CA.TrustCommand, "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain") {
		t.Fatalf("expected macOS trust CLI command, got %q", st.CA.TrustCommand)
	}

	// Check trust before running CLI command -> 400.
	if rec := doReq(http.MethodPost, "/api/ca/trust", map[string]any{}, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/ca/trust while untrusted = %d, want 400", rec.Code)
	}

	// Simulate user running the Terminal command, then verifying trust.
	tr.setTrusted(st.CA.CertPath, true)
	trustRec := doReq(http.MethodPost, "/api/ca/trust", map[string]any{}, true)
	if trustRec.Code != http.StatusOK {
		t.Fatalf("POST /api/ca/trust after CLI trust failed: %d %s", trustRec.Code, trustRec.Body.String())
	}
	st = StateSnapshot{}
	if err := json.Unmarshal(trustRec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.CA.Initialized || !st.CA.Trusted || !st.CA.Done || st.CA.TrustCommand != "" {
		t.Fatalf("expected CA initialized+trusted+done without TrustCommand, got %+v", st.CA)
	}
	if runtime.GOOS == "darwin" && !strings.Contains(st.CA.UntrustCommand, "sudo security remove-trusted-cert -d") {
		t.Fatalf("expected macOS untrust CLI command, got %q", st.CA.UntrustCommand)
	}
	oldFP := st.CA.Fingerprint

	// 4. Download public CA .crt (must NOT contain private key).
	dlRec := doReq(http.MethodGet, "/api/ca/download", nil, false)
	if dlRec.Code != http.StatusOK {
		t.Fatalf("GET /api/ca/download status=%d body=%s", dlRec.Code, dlRec.Body.String())
	}
	caPEM := dlRec.Body.Bytes()
	if strings.Contains(string(caPEM), "PRIVATE KEY") {
		t.Fatalf("downloaded .crt leaked private key!")
	}
	if !strings.Contains(dlRec.Header().Get("Content-Disposition"), ".crt") {
		t.Fatalf("missing .crt Content-Disposition: %q", dlRec.Header().Get("Content-Disposition"))
	}

	// 5. Step 2: Start HTTPS reverse proxy on an ephemeral free port pointing to upstream.
	freeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freePort := freeLn.Addr().(*net.TCPAddr).Port
	_ = freeLn.Close()

	startRec := doReq(http.MethodPost, "/api/server/start", map[string]any{
		"target":     upstreamHostPort,
		"listenPort": freePort,
	}, true)
	if startRec.Code != http.StatusOK {
		t.Fatalf("POST /api/server/start failed: %d %s", startRec.Code, startRec.Body.String())
	}
	if err := json.Unmarshal(startRec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.Server.Running || st.Server.PrimaryURL == "" {
		t.Fatalf("expected running server with PrimaryURL, got %+v", st.Server)
	}

	// Perform a real TLS handshake against the managed HTTPS proxy using ONLY the downloaded CA .crt!
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatalf("failed to parse downloaded CA PEM")
	}
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := client.Get("https://127.0.0.1:" + strings.Split(st.Server.ListenAddr, ":")[1] + "/hello")
	if err != nil {
		t.Fatalf("HTTPS request through proxy failed: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(bodyBytes) != "hello from upstream" {
		t.Fatalf("unexpected proxy response: %d %q", resp.StatusCode, string(bodyBytes))
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || !cert.IsPQHybridCurve(resp.TLS.CurveID) {
		t.Fatalf("expected TLS 1.3 + PQ hybrid key exchange, got version=%v curve=%v", resp.TLS.Version, resp.TLS.CurveID)
	}

	// Verify classical-only clients are rejected by the managed HTTPS proxy.
	classicalClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:          roots,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			},
		},
		Timeout: 5 * time.Second,
	}
	if badResp, err := classicalClient.Get("https://127.0.0.1:" + strings.Split(st.Server.ListenAddr, ":")[1] + "/hello"); err == nil {
		_ = badResp.Body.Close()
		t.Fatalf("expected classical-only client to be rejected, got curve=%v", badResp.TLS.CurveID)
	}

	// 6. Re-initialize CA while server is running -> new CA fingerprint + server restarts with new cert!
	reinitRec := doReq(http.MethodPost, "/api/ca/init", map[string]any{"force": true}, true)
	if reinitRec.Code != http.StatusOK {
		t.Fatalf("re-init failed: %d %s", reinitRec.Code, reinitRec.Body.String())
	}
	if err := json.Unmarshal(reinitRec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.CA.Fingerprint == oldFP {
		t.Fatalf("re-init did not produce a new CA")
	}
	if !st.Server.Running {
		t.Fatalf("expected HTTPS server to stay running after CA re-init")
	}

	// 7. Toggle Auto-start ON and OFF.
	autoRec := doReq(http.MethodPost, "/api/autostart", map[string]any{"enabled": true}, true)
	if autoRec.Code != http.StatusOK {
		t.Fatalf("autostart ON failed: %d %s", autoRec.Code, autoRec.Body.String())
	}
	if !auto.IsEnabled() || len(auto.args) < 2 || auto.args[1] != "--no-open" {
		t.Fatalf("autostart manager state = enabled:%v args:%v", auto.IsEnabled(), auto.args)
	}

	// 8. Stop server.
	stopRec := doReq(http.MethodPost, "/api/server/stop", map[string]any{}, true)
	if stopRec.Code != http.StatusOK {
		t.Fatalf("stop failed: %d %s", stopRec.Code, stopRec.Body.String())
	}
	if err := json.Unmarshal(stopRec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Server.Running {
		t.Fatalf("expected server stopped")
	}
}

func TestClientModeImportTrustAndRemove(t *testing.T) {
	dir := t.TempDir()
	tr := newFakeTrustRunner()
	a, err := New(Options{
		Dir:         dir,
		Port:        4791,
		Version:     "test",
		Assets:      web.Files,
		TrustRunner: tr,
		Autostart:   &fakeAutostart{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	// Switch to client mode.
	if err := a.SetMode(ModeClient); err != nil {
		t.Fatal(err)
	}
	if a.State().Mode != ModeClient {
		t.Fatalf("mode = %q, want client", a.State().Mode)
	}

	// Create two fake Server Mac CAs (one PEM, one DER) and a leaf cert (should be rejected).
	ca1, err := cert.NewCA("Mac 1 CA", 3650, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca2, err := cert.NewCA("Mac 2 CA", 3650, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sans, _ := cert.ParseHosts([]string{"mac1.local"})
	leaf, err := ca1.IssueServer(sans, 397, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// Reject private key and leaf cert uploads.
	if err := a.AddClientCert("ca.key", string(ca1.KeyPEM), ""); err == nil {
		t.Fatalf("expected private key upload to be rejected")
	}
	if err := a.AddClientCert("leaf.crt", string(leaf.CertPEM), ""); err == nil {
		t.Fatalf("expected leaf cert upload to be rejected")
	}

	// Import CA 1 (PEM via base64, like browser FileReader).
	if err := a.AddClientCert("okcert-mac1-ca.crt", "", base64.StdEncoding.EncodeToString(ca1.CertPEM)); err != nil {
		t.Fatalf("AddClientCert(ca1): %v", err)
	}
	// Import CA 2 (raw DER via base64).
	if err := a.AddClientCert("okcert-mac2-ca.cer", "", base64.StdEncoding.EncodeToString(ca2.Cert.Raw)); err != nil {
		t.Fatalf("AddClientCert(ca2 DER): %v", err)
	}

	st := a.State()
	if len(st.ClientCerts) != 2 {
		t.Fatalf("expected 2 client certs, got %d", len(st.ClientCerts))
	}
	for _, c := range st.ClientCerts {
		if c.Trusted {
			t.Fatalf("expected %s to start untrusted until CLI command is run", c.CommonName)
		}
		if runtime.GOOS == "darwin" && !strings.Contains(c.TrustCommand, "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain") {
			t.Fatalf("expected macOS trust CLI command for %s, got %q", c.CommonName, c.TrustCommand)
		}
	}

	// Simulate trusting both via Terminal command and verifying via TrustClientCert.
	id1 := cert.FingerprintSHA256(ca1.Cert)
	if err := a.TrustClientCert(id1); err == nil {
		t.Fatalf("expected TrustClientCert to fail before CLI trust")
	}
	for _, c := range st.ClientCerts {
		tr.setTrusted(c.CertPath, true)
	}
	if err := a.TrustClientCert(id1); err != nil {
		t.Fatalf("TrustClientCert(id1) after CLI trust: %v", err)
	}
	st = a.State()
	for _, c := range st.ClientCerts {
		if !c.Trusted {
			t.Fatalf("expected %s to be trusted", c.CommonName)
		}
		if runtime.GOOS == "darwin" && !strings.Contains(c.UntrustCommand, "sudo security remove-trusted-cert -d") {
			t.Fatalf("expected macOS untrust CLI command for %s, got %q", c.CommonName, c.UntrustCommand)
		}
	}

	// Removing CA 1 while still trusted in Keychain must refuse and keep file on disk.
	if err := a.RemoveClientCert(id1); err == nil {
		t.Fatalf("expected RemoveClientCert to refuse while still trusted in Keychain")
	}
	ca1Path := filepath.Join(dir, clientCADirName, id1+".crt")
	if _, err := cert.ReadPublic(ca1Path, 1024); err != nil {
		t.Fatalf("expected cert file to remain on disk while still trusted: %v", err)
	}

	// Simulate untrusting CA 1 in Terminal, then remove cleanly.
	tr.setTrusted(ca1Path, false)
	if err := a.RemoveClientCert(id1); err != nil {
		t.Fatalf("RemoveClientCert after untrust: %v", err)
	}
	st = a.State()
	if len(st.ClientCerts) != 1 || st.ClientCerts[0].CommonName != "Mac 2 CA" {
		t.Fatalf("unexpected client certs after removal: %+v", st.ClientCerts)
	}

	// Verify removed cert file is deleted from disk.
	if _, err := cert.ReadPublic(ca1Path, 1024); err == nil {
		t.Fatalf("expected removed cert file to be deleted")
	}
}

func TestEnsureServerCertRotatesLegacyP256ToP384(t *testing.T) {
	now := time.Now()
	ca, err := cert.NewCA("Rotation Test CA", 3650, now)
	if err != nil {
		t.Fatal(err)
	}
	serverDir := t.TempDir()
	sans, err := cert.ParseHosts(cert.DetectLocalHosts())
	if err != nil {
		t.Fatal(err)
	}

	// Write a valid legacy ECDSA P-256 server cert signed by ca.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: sans.Primary()},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(200 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              sans.DNSNames,
		IPAddresses:           sans.IPAddresses,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &p256Key.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(p256Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.SaveLeaf(
		filepath.Join(serverDir, serverCertFile),
		filepath.Join(serverDir, serverKeyFile),
		&cert.Leaf{
			CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		},
	); err != nil {
		t.Fatal(err)
	}

	// ensureServerCert must reject the cached P-256 cert and rotate it to P-384.
	_, leaf, err := ensureServerCert(ca, serverDir, now)
	if err != nil {
		t.Fatalf("ensureServerCert: %v", err)
	}
	ecPub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || ecPub.Curve != elliptic.P384() {
		t.Fatalf("rotated server leaf key = %T, want ECDSA P-384", leaf.PublicKey)
	}
}
