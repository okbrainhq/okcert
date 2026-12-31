package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/okbrainhq/okcert/internal/cert"
)

func TestCLIEndToEndCAIssueExportInspectVerify(t *testing.T) {
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")
	outDir := filepath.Join(tmp, "certs")
	exportedCA := filepath.Join(tmp, "exported-ca.crt")

	if code := runMain([]string{"version"}); code != 0 {
		t.Fatalf("version exit = %d, want 0", code)
	}
	if code := runMain([]string{"ca", "init", "--dir", caDir, "--name", "My Mac CA"}); code != 0 {
		t.Fatalf("ca init exit = %d, want 0", code)
	}
	// Second init without --force must fail.
	if code := runMain([]string{"ca", "init", "--dir", caDir}); code == 0 {
		t.Fatalf("duplicate ca init succeeded, want error")
	}
	if code := runMain([]string{"ca", "info", "--dir", caDir}); code != 0 {
		t.Fatalf("ca info exit = %d, want 0", code)
	}
	if code := runMain([]string{"ca", "export", "--dir", caDir, "--out", exportedCA}); code != 0 {
		t.Fatalf("ca export exit = %d, want 0", code)
	}
	// Verify exported file does NOT contain a private key.
	exportedBytes, err := os.ReadFile(exportedCA)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(exportedBytes), "PRIVATE KEY") {
		t.Fatalf("exported CA contains private key material!")
	}

	if code := runMain([]string{"issue", "--dir", caDir, "--out-dir", outDir, "mac1.local", "192.168.1.42"}); code != 0 {
		t.Fatalf("issue exit = %d, want 0", code)
	}
	certFile := filepath.Join(outDir, "mac1.local.crt")
	keyFile := filepath.Join(outDir, "mac1.local.key")
	if _, err := os.Stat(certFile); err != nil {
		t.Fatalf("expected cert at %s: %v", certFile, err)
	}
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatalf("expected key at %s: %v", keyFile, err)
	}

	if code := runMain([]string{"inspect", certFile}); code != 0 {
		t.Fatalf("inspect exit = %d, want 0", code)
	}
	if code := runMain([]string{"verify", "--ca", exportedCA, "--host", "mac1.local", certFile}); code != 0 {
		t.Fatalf("verify mac1.local exit = %d, want 0", code)
	}
	if code := runMain([]string{"verify", "--ca", exportedCA, "--host", "192.168.1.42", certFile}); code != 0 {
		t.Fatalf("verify 192.168.1.42 exit = %d, want 0", code)
	}
	if code := runMain([]string{"verify", "--ca", exportedCA, "--host", "nope.local", certFile}); code == 0 {
		t.Fatalf("verify nope.local unexpectedly succeeded")
	}
}

func TestServeHandlerModes(t *testing.T) {
	tmp := t.TempDir()
	caDir := filepath.Join(tmp, "ca")
	outDir := filepath.Join(tmp, "certs")

	if code := runMain([]string{"ca", "init", "--dir", caDir}); code != 0 {
		t.Fatalf("ca init exit = %d", code)
	}
	if code := runMain([]string{"issue", "--dir", caDir, "--out-dir", outDir, "127.0.0.1", "localhost"}); code != 0 {
		t.Fatalf("issue exit = %d", code)
	}
	certFile := filepath.Join(outDir, "127.0.0.1.crt")
	keyFile := filepath.Join(outDir, "127.0.0.1.key")

	tlsCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	caCert, _, err := cert.LoadCACert(filepath.Join(caDir, cert.CACertFileName))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	// 1. Built-in test page over HTTPS (TLS 1.3 + PQ hybrid key exchange only).
	h, _, err := buildServeHandler("", "", leaf)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = cert.ServerTLSConfig(tlsCert)
	srv.StartTLS()
	defer srv.Close()

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET test page: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "okcert HTTPS is working") {
		t.Fatalf("unexpected test page body: %q", string(body))
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || !cert.IsPQHybridCurve(resp.TLS.CurveID) {
		t.Fatalf("expected TLS 1.3 + PQ hybrid curve, got version=%v curve=%v", resp.TLS.Version, resp.TLS.CurveID)
	}
	if !strings.Contains(string(body), resp.TLS.CurveID.String()) {
		t.Fatalf("expected test page to display negotiated key exchange %q", resp.TLS.CurveID.String())
	}

	// 2. Reverse proxy mode forwarding to a local HTTP backend.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("proto=" + r.Header.Get("X-Forwarded-Proto")))
	}))
	defer backend.Close()

	proxyH, _, err := buildServeHandler(backend.URL, "", leaf)
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewUnstartedServer(proxyH)
	proxySrv.TLS = cert.ServerTLSConfig(tlsCert)
	proxySrv.StartTLS()
	defer proxySrv.Close()

	resp2, err := client.Get(proxySrv.URL)
	if err != nil {
		t.Fatalf("GET proxy: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(body2) != "proto=https" {
		t.Fatalf("proxy body = %q, want %q", string(body2), "proto=https")
	}
}
