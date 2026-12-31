package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/okbrainhq/okcert/internal/cert"
)

const (
	serverSubdir   = "server"
	serverCertFile = "server.crt"
	serverKeyFile  = "server.key"
	renewWindow    = 30 * 24 * time.Hour
)

// ServerStatus describes the current state of the managed HTTPS reverse proxy.
type ServerStatus struct {
	Running     bool     `json:"running"`
	Target      string   `json:"target"`
	ListenPort  int      `json:"listenPort"`
	ListenAddr  string   `json:"listenAddr,omitempty"`
	PrimaryURL  string   `json:"primaryUrl,omitempty"`
	URLs        []string `json:"urls"`
	CertExpires string   `json:"certExpires,omitempty"`
	Error       string   `json:"error,omitempty"`
}

type proxyManager struct {
	mu      sync.Mutex
	srv     *http.Server
	ln      net.Listener
	running bool
	status  ServerStatus
	onExit  func(err error)
}

func newProxyManager(onExit func(err error)) *proxyManager {
	return &proxyManager{
		status: ServerStatus{URLs: []string{}},
		onExit: onExit,
	}
}

func (p *proxyManager) currentStatus(cfgTarget string, cfgPort int) ServerStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := p.status
	if !p.running {
		st.Target = cfgTarget
		st.ListenPort = cfgPort
		if st.URLs == nil {
			st.URLs = []string{}
		}
	}
	return st
}

func (p *proxyManager) isRunning() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.running
}

func (p *proxyManager) start(ca *cert.CA, stateDir, targetRaw string, listenPort int, bindHost string, now time.Time) (ServerStatus, error) {
	displayTarget, targetURL, err := NormalizeTarget(targetRaw)
	if err != nil {
		return ServerStatus{}, err
	}
	if listenPort < 1 || listenPort > 65535 {
		return ServerStatus{}, fmt.Errorf("listen port must be between 1 and 65535")
	}

	serverDir := filepath.Join(stateDir, serverSubdir)
	tlsCert, leaf, err := ensureServerCert(ca, serverDir, now)
	if err != nil {
		return ServerStatus{}, err
	}

	p.stop()

	addr := net.JoinHostPort(bindHost, strconv.Itoa(listenPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		msg := friendlyListenErr(listenPort, err)
		p.mu.Lock()
		p.status = ServerStatus{
			Running:    false,
			Target:     displayTarget,
			ListenPort: listenPort,
			URLs:       []string{},
			Error:      msg,
		}
		p.mu.Unlock()
		return ServerStatus{}, errors.New(msg)
	}

	_, actualPortStr, _ := net.SplitHostPort(ln.Addr().String())
	actualPort := listenPort
	if parsed, err := strconv.Atoi(actualPortStr); err == nil && parsed > 0 {
		actualPort = parsed
	}

	proxy := buildReverseProxy(targetURL)
	tlsCfg := cert.ServerTLSConfig(tlsCert)
	srv := &http.Server{
		Handler:           proxy,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 30 * time.Second,
	}

	primaryURL, allURLs := computeReachableURLs(leaf, actualPort)
	st := ServerStatus{
		Running:     true,
		Target:      displayTarget,
		ListenPort:  actualPort,
		ListenAddr:  ln.Addr().String(),
		PrimaryURL:  primaryURL,
		URLs:        allURLs,
		CertExpires: leaf.NotAfter.UTC().Format(time.DateOnly),
	}

	p.mu.Lock()
	p.srv = srv
	p.ln = ln
	p.running = true
	p.status = st
	p.mu.Unlock()

	go func() {
		err := srv.Serve(tls.NewListener(ln, tlsCfg))
		p.mu.Lock()
		same := p.srv == srv
		if same {
			p.srv = nil
			p.ln = nil
			p.running = false
			p.status.Running = false
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				p.status.Error = err.Error()
			}
		}
		p.mu.Unlock()
		if same && p.onExit != nil && err != nil && !errors.Is(err, http.ErrServerClosed) {
			p.onExit(err)
		}
	}()

	return st, nil
}

func (p *proxyManager) stop() {
	p.mu.Lock()
	srv := p.srv
	p.srv = nil
	p.ln = nil
	p.running = false
	p.status.Running = false
	p.status.Error = ""
	p.mu.Unlock()

	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}

func buildReverseProxy(targetURL *url.URL) *httputil.ReverseProxy {
	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	proxy.FlushInterval = -1
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origHost := req.Host
		origDirector(req)
		req.Host = targetURL.Host
		req.Header.Set("X-Forwarded-Proto", "https")
		if origHost != "" {
			req.Header.Set("X-Forwarded-Host", origHost)
		}
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprintf(w, `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Upstream Unreachable</title>
<style>body{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;max-width:600px;margin:3rem auto;padding:0 1rem;background:#191919;color:#d4d4d4;line-height:1.6}code{background:#222;padding:2px 6px;border:1px solid #3a3a3a}</style>
</head><body>
<h2>502 Bad Gateway</h2>
<p>okcert HTTPS is working, but the target <code>%s</code> could not be reached.</p>
<p>Make sure your web server is running on that address.</p>
<pre>%s</pre>
</body></html>`, html.EscapeString(targetURL.String()), html.EscapeString(err.Error()))
	}
	return proxy
}

func ensureServerCert(ca *cert.CA, serverDir string, now time.Time) (tls.Certificate, *x509.Certificate, error) {
	if err := os.MkdirAll(serverDir, 0o700); err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("create server cert dir: %w", err)
	}
	hosts := cert.DetectLocalHosts()
	sans, err := cert.ParseHosts(hosts)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	certPath := filepath.Join(serverDir, serverCertFile)
	keyPath := filepath.Join(serverDir, serverKeyFile)

	// Reuse existing server cert if it is valid, signed by current CA, not near expiry, and covers all current local SANs.
	if tlsCert, leaf, ok := tryLoadMatchingServerCert(certPath, keyPath, ca.Cert, sans, now); ok {
		return tlsCert, leaf, nil
	}

	leaf, err := ca.IssueServer(sans, cert.DefaultLeafDays, now)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("issue server cert: %w", err)
	}
	if err := cert.SaveLeaf(certPath, keyPath, leaf); err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("save server cert: %w", err)
	}
	tlsCert, err := tls.X509KeyPair(leaf.CertPEM, leaf.KeyPEM)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("load issued server cert: %w", err)
	}
	return tlsCert, leaf.Cert, nil
}

func tryLoadMatchingServerCert(certPath, keyPath string, caCert *x509.Certificate, want cert.SANs, now time.Time) (tls.Certificate, *x509.Certificate, bool) {
	tlsCert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(tlsCert.Certificate) == 0 {
		return tls.Certificate{}, nil, false
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, nil, false
	}
	if len(cert.CheckBrowserCompliance(leaf, now)) > 0 {
		return tls.Certificate{}, nil, false
	}
	if leaf.NotAfter.Sub(now) < renewWindow {
		return tls.Certificate{}, nil, false
	}
	if err := cert.VerifyLeaf(leaf, caCert, "", now); err != nil {
		return tls.Certificate{}, nil, false
	}
	// Rotate legacy 256-bit (or smaller) ECDSA server certs up to P-384.
	if ecPub, ok := leaf.PublicKey.(*ecdsa.PublicKey); ok && ecPub.Params().BitSize < 384 {
		return tls.Certificate{}, nil, false
	}
	for _, dns := range want.DNSNames {
		if !slices.Contains(leaf.DNSNames, dns) {
			return tls.Certificate{}, nil, false
		}
	}
	for _, ip := range want.IPAddresses {
		found := false
		for _, have := range leaf.IPAddresses {
			if have.Equal(ip) {
				found = true
				break
			}
		}
		if !found {
			return tls.Certificate{}, nil, false
		}
	}
	return tlsCert, leaf, true
}

func computeReachableURLs(leaf *x509.Certificate, port int) (string, []string) {
	suffix := ""
	if port != 443 && port > 0 {
		suffix = ":" + strconv.Itoa(port)
	}
	localHost := cert.LocalHostname()
	var primary string
	var urls []string
	addURL := func(host string) {
		u := "https://" + host + suffix
		if !slices.Contains(urls, u) {
			urls = append(urls, u)
		}
	}
	if localHost != "" {
		primary = "https://" + localHost + suffix
		addURL(localHost)
	}
	for _, d := range leaf.DNSNames {
		if strings.HasPrefix(d, "*.") || d == "localhost" {
			continue
		}
		addURL(d)
	}
	for _, ip := range leaf.IPAddresses {
		if ip.IsLoopback() {
			continue
		}
		host := ip.String()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		addURL(host)
	}
	if primary == "" && len(urls) > 0 {
		primary = urls[0]
	}
	if primary == "" {
		primary = "https://localhost" + suffix
		addURL("localhost")
	}
	return primary, urls
}

func friendlyListenErr(port int, err error) string {
	s := err.Error()
	if strings.Contains(s, "address already in use") {
		return fmt.Sprintf("port %d is already in use by another program — choose another listen port (e.g. 8443) or stop the other service", port)
	}
	if strings.Contains(s, "permission denied") {
		return fmt.Sprintf("permission denied binding port %d — try a higher port such as 8443", port)
	}
	return fmt.Sprintf("could not listen on port %d: %v", port, err)
}
