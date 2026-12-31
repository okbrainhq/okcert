package app

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/okbrainhq/okcert/internal/cert"
	"github.com/okbrainhq/okcert/internal/trust"
)

const clientCADirName = "client-cas"

// Options configures an okcert Web UI + HTTPS proxy application instance.
type Options struct {
	Dir        string
	Port       int
	Version    string
	Dev        bool
	Assets     fs.FS
	LaunchExec string // executable path for macOS LaunchAgent (e.g. OkCert.app/Contents/MacOS/OkCert)
	MenuIn     io.Reader
	MenuOut    io.Writer
	Ready      func(url string)

	// Optional test overrides.
	TrustRunner trust.Runner
	TrustScope  trust.Scope
	Autostart   AutostartManager
	ProxyBind   string // defaults to "" (all interfaces); tests may set "127.0.0.1"
	Now         func() time.Time
}

// CAStatus summarizes the local CA for Server mode.
type CAStatus struct {
	Initialized    bool   `json:"initialized"`
	Trusted        bool   `json:"trusted"`
	Done           bool   `json:"done"`
	CommonName     string `json:"commonName,omitempty"`
	Organization   string `json:"organization,omitempty"`
	Fingerprint    string `json:"fingerprint,omitempty"`
	NotBefore      string `json:"notBefore,omitempty"`
	NotAfter       string `json:"notAfter,omitempty"`
	DownloadName   string `json:"downloadName,omitempty"`
	CertPath       string `json:"certPath,omitempty"`
	TrustCommand   string `json:"trustCommand,omitempty"`
	UntrustCommand string `json:"untrustCommand,omitempty"`
}

// ClientCertStatus extends ClientCertRecord with live OS trust state.
type ClientCertStatus struct {
	ID             string `json:"id"`
	Filename       string `json:"filename"`
	CommonName     string `json:"commonName"`
	Organization   string `json:"organization,omitempty"`
	Fingerprint    string `json:"fingerprint"`
	NotBefore      string `json:"notBefore"`
	NotAfter       string `json:"notAfter"`
	AddedAt        string `json:"addedAt"`
	Trusted        bool   `json:"trusted"`
	Expired        bool   `json:"expired"`
	CertPath       string `json:"certPath,omitempty"`
	TrustCommand   string `json:"trustCommand,omitempty"`
	UntrustCommand string `json:"untrustCommand,omitempty"`
}

// StateSnapshot is returned by GET /api/state and pushed over SSE.
type StateSnapshot struct {
	Version            string             `json:"version"`
	Dev                bool               `json:"dev"`
	Mode               string             `json:"mode"`
	LocalHostname      string             `json:"localHostname"`
	StateDir           string             `json:"stateDir"`
	Autostart          bool               `json:"autostart"`
	AutostartSupported bool               `json:"autostartSupported"`
	CA                 CAStatus           `json:"ca"`
	Server             ServerStatus       `json:"server"`
	ClientCerts        []ClientCertStatus `json:"clientCerts"`
}

// userError carries an HTTP status code and user-friendly message/field.
type userError struct {
	message string
	field   string
	status  int
}

func (e *userError) Error() string { return e.message }

// App owns the runtime state, HTTPS proxy, CA operations, and loopback UI server.
type App struct {
	opts        Options
	trustRunner trust.Runner
	trustScope  trust.Scope
	autostart   AutostartManager
	now         func() time.Time

	mu            sync.Mutex
	settings      Settings
	trustSig      string
	lastCATrusted bool

	proxy *proxyManager
	hub   *hub
	logs  *logBuffer
}

// New constructs an App instance (exported so tests can exercise handlers directly).
func New(opts Options) (*App, error) {
	if opts.Dir == "" {
		return nil, errors.New("state directory is required")
	}
	if opts.Port == 0 {
		opts.Port = DefaultAppPort
		if opts.Dev {
			opts.Port = DefaultDevAppPort
		}
	}
	if opts.TrustRunner == nil {
		opts.TrustRunner = trust.DefaultRunner()
	}
	if opts.TrustScope == "" {
		opts.TrustScope = trust.ScopeSystem
	}
	if opts.Autostart == nil {
		opts.Autostart = NewAutostartManager(opts.Dev)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	settings, err := loadSettings(opts.Dir)
	if err != nil {
		return nil, err
	}

	a := &App{
		opts:        opts,
		trustRunner: opts.TrustRunner,
		trustScope:  opts.TrustScope,
		autostart:   opts.Autostart,
		now:         opts.Now,
		settings:    settings,
		hub:         newHub(),
		logs:        newLogBuffer(200),
	}
	a.proxy = newProxyManager(func(err error) {
		a.logf("ERROR", "HTTPS server stopped unexpectedly: %v", err)
		a.hub.notify()
	})
	return a, nil
}

// Run acquires the single-instance lock, starts the loopback Web UI server
// (127.0.0.1 only), runs auto-start if configured, and blocks until ctx is done.
func Run(ctx context.Context, opts Options) error {
	a, err := New(opts)
	if err != nil {
		return err
	}
	lock, err := acquireLock(a.opts.Dir)
	if err != nil {
		return err
	}
	defer lock.release()
	defer a.Close()

	srv := newServer(a, a.opts.Port)
	ln, err := net.Listen("tcp", srv.address)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", srv.address, err)
	}
	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 15 * time.Second,
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	a.logf("INFO", "Web UI listening on %s", srv.url())

	// Auto-start HTTPS proxy if enabled and configured.
	a.maybeAutostartServer()

	if a.opts.Ready != nil {
		a.opts.Ready(srv.url())
	}

	var menuDone chan struct{}
	if a.opts.MenuIn != nil && a.opts.MenuOut != nil {
		m := &menu{app: a, out: a.opts.MenuOut, errors: make(chan string, 8)}
		menuDone = make(chan struct{})
		go m.read(a.opts.MenuIn, cancel)
		go func() {
			defer close(menuDone)
			m.write(ctx, cancel, srv.url())
		}()
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.Serve(ln)
	}()

	var serveErr error
	select {
	case serveErr = <-errCh:
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		}
	case <-ctx.Done():
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = httpSrv.Shutdown(shutCtx)
		shutCancel()
		serveErr = nil
	}

	a.Close()
	if menuDone != nil {
		<-menuDone
	}
	return serveErr
}

// Close stops the managed HTTPS proxy cleanly.
func (a *App) Close() {
	a.proxy.stop()
}

func (a *App) maybeAutostartServer() {
	a.mu.Lock()
	s := a.settings
	a.mu.Unlock()
	if !s.Autostart || s.Mode != ModeServer || strings.TrimSpace(s.Target) == "" {
		return
	}
	if _, err := cert.LoadCA(a.opts.Dir); err != nil {
		return
	}
	a.logf("INFO", "Auto-starting HTTPS server for %s on port %d", s.Target, s.ListenPort)
	if err := a.StartServer(s.Target, s.ListenPort); err != nil {
		a.logf("WARN", "Auto-start HTTPS server failed: %v", err)
	}
}

func (a *App) logf(level, format string, args ...any) {
	a.logs.add(level, fmt.Sprintf(format, args...))
	a.hub.notify()
}

// State computes the full current state snapshot for the Web UI and menu bar.
func (a *App) State() StateSnapshot {
	a.mu.Lock()
	s := a.settings
	clientRecs := append([]ClientCertRecord(nil), s.ClientCerts...)
	a.mu.Unlock()

	localHost := cert.LocalHostname()
	if localHost == "" {
		localHost = "localhost"
	}

	caStatus := a.inspectLocalCA(localHost)
	srvStatus := a.proxy.currentStatus(s.Target, s.ListenPort)

	clientStatuses := make([]ClientCertStatus, 0, len(clientRecs))
	now := a.now()
	var sigBuilder strings.Builder
	fmt.Fprintf(&sigBuilder, "ca:%t:%t;", caStatus.Initialized, caStatus.Trusted)
	for _, rec := range clientRecs {
		certPath := filepath.Join(a.opts.Dir, clientCADirName, rec.File)
		absPath, err := filepath.Abs(certPath)
		if err != nil {
			absPath = certPath
		}
		trusted := false
		fp := rec.ID
		expired := false
		var trustCmd, untrustCmd string
		if parsed, _, err := cert.LoadCACert(certPath); err == nil {
			fp = cert.FingerprintSHA256Colon(parsed)
			expired = now.After(parsed.NotAfter)
			if ok, err := trust.IsTrusted(a.trustRunner, certPath); err == nil {
				trusted = ok
			}
			if trusted {
				untrustCmd = trust.RemoveCommand(a.trustRunner, absPath, parsed, a.trustScope)
			} else {
				trustCmd = trust.InstallCommand(a.trustRunner, absPath, a.trustScope)
			}
		}
		fmt.Fprintf(&sigBuilder, "%s:%t;", rec.ID, trusted)
		clientStatuses = append(clientStatuses, ClientCertStatus{
			ID:             rec.ID,
			Filename:       rec.Filename,
			CommonName:     rec.CommonName,
			Organization:   rec.Organization,
			Fingerprint:    fp,
			NotBefore:      rec.NotBefore,
			NotAfter:       rec.NotAfter,
			AddedAt:        rec.AddedAt,
			Trusted:        trusted,
			Expired:        expired,
			CertPath:       absPath,
			TrustCommand:   trustCmd,
			UntrustCommand: untrustCmd,
		})
	}

	sig := sigBuilder.String()
	notifyChange := false
	caJustTrusted := false
	a.mu.Lock()
	if a.trustSig != "" && a.trustSig != sig {
		notifyChange = true
		if !a.lastCATrusted && caStatus.Trusted {
			caJustTrusted = true
		}
	}
	a.trustSig = sig
	a.lastCATrusted = caStatus.Trusted
	a.mu.Unlock()
	if caJustTrusted {
		a.logf("INFO", "Local CA is now trusted in macOS Keychain")
	} else if notifyChange {
		a.hub.notify()
	}

	return StateSnapshot{
		Version:            a.opts.Version,
		Dev:                a.opts.Dev,
		Mode:               s.Mode,
		LocalHostname:      localHost,
		StateDir:           a.opts.Dir,
		Autostart:          s.Autostart,
		AutostartSupported: a.autostart.Supported(),
		CA:                 caStatus,
		Server:             srvStatus,
		ClientCerts:        clientStatuses,
	}
}

func (a *App) inspectLocalCA(localHost string) CAStatus {
	ca, err := cert.LoadCA(a.opts.Dir)
	if err != nil {
		return CAStatus{}
	}
	caCertPath := filepath.Join(a.opts.Dir, cert.CACertFileName)
	absPath, err := filepath.Abs(caCertPath)
	if err != nil {
		absPath = caCertPath
	}
	trusted, _ := trust.IsTrusted(a.trustRunner, caCertPath)
	org := ""
	if len(ca.Cert.Subject.Organization) > 0 {
		org = strings.Join(ca.Cert.Subject.Organization, ", ")
	}
	st := CAStatus{
		Initialized:  true,
		Trusted:      trusted,
		Done:         trusted,
		CommonName:   ca.Cert.Subject.CommonName,
		Organization: org,
		Fingerprint:  cert.FingerprintSHA256Colon(ca.Cert),
		NotBefore:    ca.Cert.NotBefore.UTC().Format(time.DateOnly),
		NotAfter:     ca.Cert.NotAfter.UTC().Format(time.DateOnly),
		DownloadName: caDownloadFilename(localHost),
		CertPath:     absPath,
	}
	if trusted {
		st.UntrustCommand = trust.RemoveCommand(a.trustRunner, absPath, ca.Cert, a.trustScope)
	} else {
		st.TrustCommand = trust.InstallCommand(a.trustRunner, absPath, a.trustScope)
	}
	return st
}

func caDownloadFilename(localHost string) string {
	stem := strings.TrimSuffix(localHost, ".local")
	stem = cert.DefaultFileBase(stem)
	if stem == "" || stem == "localhost" {
		return "okcert-ca.crt"
	}
	return "okcert-" + stem + "-ca.crt"
}

// SetMode switches between "server" and "client".
func (a *App) SetMode(mode string) error {
	if mode != ModeServer && mode != ModeClient {
		return &userError{message: "Mode must be 'server' or 'client'.", field: "mode"}
	}
	a.mu.Lock()
	a.settings.Mode = mode
	s := a.settings
	a.mu.Unlock()

	if err := saveSettings(a.opts.Dir, s); err != nil {
		return err
	}
	a.logf("INFO", "Switched to %s mode", mode)
	return nil
}

// InitCA creates (or re-creates if force=true) the local Root CA on disk.
// On macOS 11+, System Keychain trust requires interactive terminal authorization,
// so the Web UI displays a copyable CLI command when the CA is not yet trusted.
func (a *App) InitCA(force bool, commonName string) error {
	caCertPath := filepath.Join(a.opts.Dir, cert.CACertFileName)
	oldCA, oldErr := cert.LoadCA(a.opts.Dir)
	exists := oldErr == nil

	if exists && !force {
		trusted, _ := trust.IsTrusted(a.trustRunner, caCertPath)
		if trusted {
			a.logf("INFO", "Local CA is already initialized and trusted")
			return nil
		}
		a.logf("INFO", "Local CA already exists; run the Terminal command to trust it in macOS Keychain")
		a.hub.notify()
		return nil
	}

	if force && exists {
		if trusted, _ := trust.IsTrusted(a.trustRunner, caCertPath); trusted {
			a.logf("INFO", "Replacing previous local CA (%s)", oldCA.Cert.Subject.CommonName)
		}
	}

	cn := strings.TrimSpace(commonName)
	if cn == "" {
		cn = defaultLocalCACN()
	}
	ca, err := cert.NewCA(cn, cert.DefaultCADays, a.now())
	if err != nil {
		return err
	}
	if err := cert.SaveCA(a.opts.Dir, ca); err != nil {
		return err
	}
	// Remove stale server cert so next start/restart issues under the new CA.
	_ = os.Remove(filepath.Join(a.opts.Dir, serverSubdir, serverCertFile))
	_ = os.Remove(filepath.Join(a.opts.Dir, serverSubdir, serverKeyFile))

	a.logf("INFO", "Created local CA: %s", ca.Cert.Subject.CommonName)
	if trusted, _ := trust.IsTrusted(a.trustRunner, caCertPath); trusted {
		a.logf("INFO", "Local CA is trusted in macOS Keychain")
	} else {
		a.logf("INFO", "Run the Terminal command shown in the Web UI to trust the local CA in macOS Keychain")
	}

	// If HTTPS server is running, restart it seamlessly with a fresh cert signed by the new CA.
	if a.proxy.isRunning() {
		a.mu.Lock()
		target, port := a.settings.Target, a.settings.ListenPort
		a.mu.Unlock()
		if _, err := a.proxy.start(ca, a.opts.Dir, target, port, a.opts.ProxyBind, a.now()); err != nil {
			a.logf("WARN", "Failed to restart HTTPS server with new CA: %v", err)
		} else {
			a.logf("INFO", "Restarted HTTPS server with certificate from new CA")
		}
	}

	a.hub.notify()
	return nil
}

func defaultLocalCACN() string {
	host := strings.TrimSuffix(cert.LocalHostname(), ".local")
	if host == "" || host == "localhost" {
		return cert.DefaultCACommonName
	}
	return fmt.Sprintf("%s (%s)", cert.DefaultCACommonName, host)
}

// TrustLocalCA checks whether the existing local ca.crt is trusted in macOS Keychain.
func (a *App) TrustLocalCA() error {
	ca, err := cert.LoadCA(a.opts.Dir)
	if err != nil {
		return &userError{message: "Initialize the CA first before checking trust.", status: http.StatusBadRequest}
	}
	caCertPath := filepath.Join(a.opts.Dir, cert.CACertFileName)
	trusted, _ := trust.IsTrusted(a.trustRunner, caCertPath)
	a.hub.notify()
	if !trusted {
		return &userError{
			message: "Local CA is not trusted in macOS Keychain yet. Run the Terminal command above, then click Check Trust Status.",
			status:  http.StatusBadRequest,
		}
	}
	a.logf("INFO", "Verified local CA (%s) is trusted in macOS Keychain", ca.Cert.Subject.CommonName)
	return nil
}

// DownloadCA returns the public CA certificate PEM bytes and suggested filename.
func (a *App) DownloadCA() (string, []byte, error) {
	caCertPath := filepath.Join(a.opts.Dir, cert.CACertFileName)
	_, pemBytes, err := cert.LoadCACert(caCertPath)
	if err != nil {
		return "", nil, &userError{message: "Local CA has not been initialized yet.", status: http.StatusNotFound}
	}
	return caDownloadFilename(cert.LocalHostname()), pemBytes, nil
}

// UpdateServerConfig validates and persists target and listenPort.
// If the HTTPS server is currently running, it restarts with the new config.
func (a *App) UpdateServerConfig(target string, listenPort int) error {
	displayTarget, _, err := NormalizeTarget(target)
	if err != nil {
		return &userError{message: err.Error(), field: "target"}
	}
	if listenPort == 0 {
		listenPort = DefaultListenPort
	}
	if listenPort < 1 || listenPort > 65535 {
		return &userError{message: "Listen port must be between 1 and 65535.", field: "listenPort"}
	}

	a.mu.Lock()
	a.settings.Target = displayTarget
	a.settings.ListenPort = listenPort
	s := a.settings
	a.mu.Unlock()

	if err := saveSettings(a.opts.Dir, s); err != nil {
		return err
	}
	a.logf("INFO", "Saved server config: target=%s listenPort=%d", displayTarget, listenPort)

	if a.proxy.isRunning() {
		return a.StartServer(displayTarget, listenPort)
	}
	a.hub.notify()
	return nil
}

// StartServer starts the HTTPS reverse proxy for target on listenPort.
func (a *App) StartServer(target string, listenPort int) error {
	ca, err := cert.LoadCA(a.opts.Dir)
	if err != nil {
		return &userError{message: "Initialize the local CA (Step 1) before starting the HTTPS server."}
	}

	a.mu.Lock()
	if strings.TrimSpace(target) == "" {
		target = a.settings.Target
	}
	if listenPort == 0 {
		listenPort = a.settings.ListenPort
	}
	a.mu.Unlock()

	displayTarget, _, err := NormalizeTarget(target)
	if err != nil {
		return &userError{message: err.Error(), field: "target"}
	}
	if listenPort < 1 || listenPort > 65535 {
		return &userError{message: "Listen port must be between 1 and 65535.", field: "listenPort"}
	}

	a.mu.Lock()
	a.settings.Target = displayTarget
	a.settings.ListenPort = listenPort
	s := a.settings
	a.mu.Unlock()
	if err := saveSettings(a.opts.Dir, s); err != nil {
		return err
	}

	st, err := a.proxy.start(ca, a.opts.Dir, displayTarget, listenPort, a.opts.ProxyBind, a.now())
	if err != nil {
		a.hub.notify()
		return &userError{message: err.Error(), field: "listenPort"}
	}
	a.logf("INFO", "HTTPS server started: %s -> %s", st.PrimaryURL, st.Target)
	a.hub.notify()
	return nil
}

// StopServer stops the HTTPS reverse proxy.
func (a *App) StopServer() error {
	if a.proxy.isRunning() {
		a.proxy.stop()
		a.logf("INFO", "HTTPS server stopped")
	}
	a.hub.notify()
	return nil
}

// SetAutostart toggles auto-start (persists setting and installs/removes macOS LaunchAgent).
func (a *App) SetAutostart(enabled bool) error {
	if a.autostart.Supported() {
		args, err := a.autostartProgramArgs()
		if err != nil {
			return err
		}
		if err := a.autostart.SetEnabled(enabled, args); err != nil {
			return &userError{message: fmt.Sprintf("Failed to update auto-start: %v", err)}
		}
	}

	a.mu.Lock()
	a.settings.Autostart = enabled
	s := a.settings
	a.mu.Unlock()
	if err := saveSettings(a.opts.Dir, s); err != nil {
		return err
	}
	if enabled {
		a.logf("INFO", "Auto-start enabled (OkCert will start at login and launch the HTTPS server)")
	} else {
		a.logf("INFO", "Auto-start disabled")
	}
	a.hub.notify()
	return nil
}

func (a *App) autostartProgramArgs() ([]string, error) {
	if a.opts.LaunchExec != "" {
		args := []string{a.opts.LaunchExec, "--no-open"}
		return args, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	args := []string{exe, "app", "--state-dir", a.opts.Dir, "--port", strconv.Itoa(a.opts.Port)}
	if a.opts.Dev {
		args = append(args, "--dev")
	}
	return args, nil
}

// AddClientCert imports a CA certificate (.crt/.pem/.cer), validates it, and
// saves a managed copy. The Web UI provides a Terminal command to trust it in
// macOS System Keychain when it is not yet trusted.
func (a *App) AddClientCert(filename, pemText, dataBase64 string) error {
	var raw []byte
	switch {
	case dataBase64 != "":
		var err error
		raw, err = base64.StdEncoding.DecodeString(dataBase64)
		if err != nil {
			return &userError{message: "Could not decode uploaded certificate file."}
		}
	case pemText != "":
		raw = []byte(pemText)
	default:
		return &userError{message: "Certificate file is empty."}
	}

	parsed, canonicalPEM, err := cert.ParseCertAny(raw)
	if err != nil {
		return &userError{message: fmt.Sprintf("Invalid certificate file: %v", err)}
	}
	if err := cert.ValidateCACert(parsed); err != nil {
		return &userError{message: fmt.Sprintf("Not a valid CA certificate (%v). Export the CA .crt from Server mode.", err)}
	}

	id := cert.FingerprintSHA256(parsed)
	cleanName := sanitizeDisplayFilename(filename)
	if cleanName == "" {
		cleanName = cert.DefaultFileBase(parsed.Subject.CommonName) + ".crt"
	}

	clientDir := filepath.Join(a.opts.Dir, clientCADirName)
	if err := os.MkdirAll(clientDir, 0o700); err != nil {
		return err
	}
	fileName := id + ".crt"
	destPath := filepath.Join(clientDir, fileName)

	if err := cert.WritePublic(destPath, canonicalPEM); err != nil {
		return err
	}

	org := ""
	if len(parsed.Subject.Organization) > 0 {
		org = strings.Join(parsed.Subject.Organization, ", ")
	}
	rec := ClientCertRecord{
		ID:           id,
		Filename:     cleanName,
		CommonName:   parsed.Subject.CommonName,
		Organization: org,
		NotBefore:    parsed.NotBefore.UTC().Format(time.DateOnly),
		NotAfter:     parsed.NotAfter.UTC().Format(time.DateOnly),
		AddedAt:      a.now().UTC().Format(time.RFC3339),
		File:         fileName,
	}

	a.mu.Lock()
	idx := slices.IndexFunc(a.settings.ClientCerts, func(r ClientCertRecord) bool { return r.ID == id })
	if idx >= 0 {
		a.settings.ClientCerts[idx] = rec
	} else {
		a.settings.ClientCerts = append(a.settings.ClientCerts, rec)
	}
	s := a.settings
	a.mu.Unlock()

	if err := saveSettings(a.opts.Dir, s); err != nil {
		return err
	}
	if trusted, _ := trust.IsTrusted(a.trustRunner, destPath); trusted {
		a.logf("INFO", "Imported CA certificate (already trusted): %s (%s)", rec.CommonName, rec.Filename)
	} else {
		a.logf("INFO", "Imported CA certificate: %s (%s) — run its Terminal command to trust in macOS Keychain", rec.CommonName, rec.Filename)
	}
	a.hub.notify()
	return nil
}

// TrustClientCert verifies whether an imported client CA certificate is trusted
// in macOS Keychain.
func (a *App) TrustClientCert(id string) error {
	rec, ok := a.findClientCert(id)
	if !ok {
		return &userError{message: "Certificate not found.", status: http.StatusNotFound}
	}
	certPath := filepath.Join(a.opts.Dir, clientCADirName, rec.File)
	trusted, _ := trust.IsTrusted(a.trustRunner, certPath)
	a.hub.notify()
	if !trusted {
		return &userError{
			message: "Certificate is not trusted in macOS Keychain yet. Run its Terminal command, then click Check Trust Status.",
			status:  http.StatusBadRequest,
		}
	}
	a.logf("INFO", "Verified CA certificate is trusted: %s", rec.CommonName)
	return nil
}

// RemoveClientCert removes a client CA certificate's managed copy and entry
// once it is no longer trusted in macOS Keychain.
func (a *App) RemoveClientCert(id string) error {
	rec, ok := a.findClientCert(id)
	if !ok {
		return &userError{message: "Certificate not found.", status: http.StatusNotFound}
	}
	certPath := filepath.Join(a.opts.Dir, clientCADirName, rec.File)
	if _, _, err := cert.LoadCACert(certPath); err == nil {
		if trusted, _ := trust.IsTrusted(a.trustRunner, certPath); trusted {
			return &userError{
				message: "This certificate is still trusted in macOS System Keychain. Run the Terminal command to untrust it first, then click Check & Remove.",
				status:  http.StatusBadRequest,
			}
		}
	}
	_ = os.Remove(certPath)

	a.mu.Lock()
	a.settings.ClientCerts = slices.DeleteFunc(a.settings.ClientCerts, func(r ClientCertRecord) bool {
		return r.ID == id
	})
	s := a.settings
	a.mu.Unlock()

	if err := saveSettings(a.opts.Dir, s); err != nil {
		return err
	}
	a.logf("INFO", "Removed CA certificate: %s (%s)", rec.CommonName, rec.Filename)
	a.hub.notify()
	return nil
}

func (a *App) findClientCert(id string) (ClientCertRecord, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range a.settings.ClientCerts {
		if r.ID == id {
			return r, true
		}
	}
	return ClientCertRecord{}, false
}

func sanitizeDisplayFilename(name string) string {
	base := filepath.Base(strings.TrimSpace(name))
	if base == "." || base == "/" || base == "" {
		return ""
	}
	return base
}
