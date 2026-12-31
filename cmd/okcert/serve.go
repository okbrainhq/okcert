package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/okbrainhq/okcert/internal/cert"
)

func init() { commands["serve"] = runServe }

func runServe(args []string) error {
	f := flag.NewFlagSet("okcert serve", flag.ContinueOnError)
	certFile := f.String("cert", "", "server certificate PEM `file` (required)")
	keyFile := f.String("key", "", "server private key PEM `file` (required)")
	listen := f.String("listen", ":8443", "address to listen on, e.g. :8443 or 0.0.0.0:443")
	target := f.String("target", "", "reverse-proxy HTTPS requests to this HTTP backend `URL` (e.g. http://127.0.0.1:3000)")
	dir := f.String("dir", "", "serve static files from this `directory` over HTTPS")
	f.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: okcert serve --cert CERT --key KEY [flags]

Serve HTTPS using your certificate and private key:
  - With --target URL:  HTTPS reverse proxy in front of your local web server
  - With --dir PATH:    HTTPS static file server
  - With neither:       built-in HTTPS test page to verify Mac 2 -> Mac 1 trust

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
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", f.Args())
	}
	if *certFile == "" || *keyFile == "" {
		return errors.New("--cert and --key are required")
	}
	if *target != "" && *dir != "" {
		return errors.New("use either --target or --dir, not both")
	}

	tlsCert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		return fmt.Errorf("load cert/key: %w", err)
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse leaf cert: %w", err)
	}

	handler, modeDesc, err := buildServeHandler(*target, *dir, leaf)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	tlsCfg := cert.ServerTLSConfig(tlsCert)
	srv := &http.Server{
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 30 * time.Second,
	}

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	fmt.Printf("HTTPS server listening on %s (%s, TLS 1.3 PQ hybrid key exchange only)\n", ln.Addr().String(), modeDesc)
	if ecPub, ok := leaf.PublicKey.(*ecdsa.PublicKey); ok && ecPub.Params().BitSize < 384 {
		fmt.Fprintf(os.Stderr, "warning: %s uses %s; consider re-issuing with ECDSA P-384 via \"okcert issue\"\n", *certFile, ecPub.Curve.Params().Name)
	}
	printServeURLs(leaf, port)
	fmt.Println("Press Ctrl-C to stop.")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(tls.NewListener(ln, tlsCfg))
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	}
}

func buildServeHandler(target, dir string, leaf *x509.Certificate) (http.Handler, string, error) {
	if target != "" {
		u, err := url.Parse(target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, "", fmt.Errorf("invalid --target %q: want http://host:port or https://host:port", target)
		}
		proxy := httputil.NewSingleHostReverseProxy(u)
		proxy.FlushInterval = -1
		origDirector := proxy.Director
		proxy.Director = func(req *http.Request) {
			origHost := req.Host
			origDirector(req)
			req.Header.Set("X-Forwarded-Proto", "https")
			if origHost != "" {
				req.Header.Set("X-Forwarded-Host", origHost)
			}
		}
		return proxy, fmt.Sprintf("proxying to %s", u.String()), nil
	}
	if dir != "" {
		st, err := os.Stat(dir)
		if err != nil || !st.IsDir() {
			return nil, "", fmt.Errorf("invalid --dir %q: must be an existing directory", dir)
		}
		return http.FileServer(http.Dir(dir)), fmt.Sprintf("serving %s", dir), nil
	}

	// Built-in HTTPS verification page.
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsVer := "unknown"
		keyExchange := "unknown"
		if r.TLS != nil {
			tlsVer = tls.VersionName(r.TLS.Version)
			if r.TLS.CurveID != 0 {
				keyExchange = r.TLS.CurveID.String()
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>okcert HTTPS OK</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;max-width:640px;margin:3rem auto;padding:0 1rem;line-height:1.6}code{background:#f2f2f7;padding:.15rem .35rem;border-radius:4px}</style>
</head>
<body>
<h1>okcert HTTPS is working</h1>
<p>Your browser accepted the certificate for <code>%s</code>.</p>
<ul>
  <li><strong>TLS version:</strong> %s</li>
  <li><strong>Key exchange:</strong> %s</li>
  <li><strong>Certificate CN:</strong> %s</li>
  <li><strong>Valid until:</strong> %s</li>
</ul>
</body>
</html>
`, html.EscapeString(r.Host), html.EscapeString(tlsVer), html.EscapeString(keyExchange), html.EscapeString(leaf.Subject.CommonName), html.EscapeString(leaf.NotAfter.Format(time.DateOnly)))
	})
	return h, "built-in HTTPS test page", nil
}

func printServeURLs(leaf *x509.Certificate, port string) {
	suffix := ""
	if port != "" && port != "443" {
		suffix = ":" + port
	}
	var urls []string
	for _, d := range leaf.DNSNames {
		if strings.HasPrefix(d, "*.") {
			continue
		}
		urls = append(urls, fmt.Sprintf("https://%s%s", d, suffix))
	}
	for _, ip := range leaf.IPAddresses {
		host := ip.String()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		urls = append(urls, fmt.Sprintf("https://%s%s", host, suffix))
	}
	if len(urls) > 0 {
		fmt.Println("Reachable URLs:")
		for _, u := range urls {
			fmt.Printf("  %s\n", u)
		}
	}
}
