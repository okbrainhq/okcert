package app

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	tokenHeader  = "X-OkCert-Token"
	tokenMark    = "__OKCERT_TOKEN__"
	bodyLimit    = 64 << 10  // 64 KiB for JSON settings/control requests
	certMaxBody  = 512 << 10 // 512 KiB for base64-encoded .crt uploads
	maxStreams   = 16
	eventPause   = 120 * time.Millisecond
	eventBeat    = 15 * time.Second
	eventTimeout = 10 * time.Second
)

// server serves the loopback-only (127.0.0.1) Web UI and JSON API.
type server struct {
	app            *App
	port           int
	address, token string
	streams        atomic.Int32
}

func newServer(a *App, port int) *server {
	tok := make([]byte, 32)
	_, _ = rand.Read(tok)
	return &server{
		app:     a,
		port:    port,
		address: "127.0.0.1:" + strconv.Itoa(port),
		token:   hex.EncodeToString(tok),
	}
}

func (s *server) url() string { return "http://" + s.address + "/" }

var staticAssets = map[string]string{
	"index.html":   "text/html; charset=utf-8",
	"ok-theme.css": "text/css; charset=utf-8",
	"app.css":      "text/css; charset=utf-8",
	"app.js":       "text/javascript; charset=utf-8",
	"icon.svg":     "image/svg+xml",
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")

	if err := s.authorize(r); err != nil {
		fail(w, http.StatusForbidden, err)
		return
	}

	switch r.URL.Path {
	case "/api/state":
		if requireMethod(w, r, http.MethodGet) {
			sendJSON(w, http.StatusOK, s.app.State())
		}
	case "/api/events":
		if requireMethod(w, r, http.MethodGet) {
			s.events(w, r)
		}
	case "/api/ca/download":
		if requireMethod(w, r, http.MethodGet) {
			name, pemBytes, err := s.app.DownloadCA()
			if err != nil {
				s.reply(w, err)
				return
			}
			w.Header().Set("Content-Type", "application/x-x509-ca-cert")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
			w.Header().Set("Content-Length", strconv.Itoa(len(pemBytes)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(pemBytes)
		}
	case "/api/mode":
		if data, ok := readJSONBody(w, r, bodyLimit); ok {
			var req struct {
				Mode string `json:"mode"`
			}
			if err := decodeStrictJSON(data, &req); err != nil {
				s.reply(w, &userError{message: "Invalid request payload."})
				return
			}
			s.reply(w, s.app.SetMode(req.Mode))
		}
	case "/api/ca/init":
		if data, ok := readJSONBody(w, r, bodyLimit); ok {
			var req struct {
				Force      bool   `json:"force"`
				CommonName string `json:"commonName"`
			}
			if len(bytes.TrimSpace(data)) > 0 {
				if err := decodeStrictJSON(data, &req); err != nil {
					s.reply(w, &userError{message: "Invalid request payload."})
					return
				}
			}
			s.reply(w, s.app.InitCA(req.Force, req.CommonName))
		}
	case "/api/ca/trust":
		if _, ok := readJSONBody(w, r, bodyLimit); ok {
			s.reply(w, s.app.TrustLocalCA())
		}
	case "/api/server/config":
		if data, ok := readJSONBody(w, r, bodyLimit); ok {
			var req struct {
				Target     string `json:"target"`
				ListenPort int    `json:"listenPort"`
			}
			if err := decodeStrictJSON(data, &req); err != nil {
				s.reply(w, &userError{message: "Invalid request payload."})
				return
			}
			s.reply(w, s.app.UpdateServerConfig(req.Target, req.ListenPort))
		}
	case "/api/server/start":
		if data, ok := readJSONBody(w, r, bodyLimit); ok {
			var req struct {
				Target     string `json:"target"`
				ListenPort int    `json:"listenPort"`
			}
			if len(bytes.TrimSpace(data)) > 0 {
				if err := decodeStrictJSON(data, &req); err != nil {
					s.reply(w, &userError{message: "Invalid request payload."})
					return
				}
			}
			s.reply(w, s.app.StartServer(req.Target, req.ListenPort))
		}
	case "/api/server/stop":
		if _, ok := readJSONBody(w, r, bodyLimit); ok {
			s.reply(w, s.app.StopServer())
		}
	case "/api/autostart":
		if data, ok := readJSONBody(w, r, bodyLimit); ok {
			var req struct {
				Enabled bool `json:"enabled"`
			}
			if err := decodeStrictJSON(data, &req); err != nil {
				s.reply(w, &userError{message: "Invalid request payload."})
				return
			}
			s.reply(w, s.app.SetAutostart(req.Enabled))
		}
	case "/api/client/certs":
		if data, ok := readJSONBody(w, r, certMaxBody); ok {
			var req struct {
				Filename   string `json:"filename"`
				PEM        string `json:"pem"`
				DataBase64 string `json:"dataBase64"`
			}
			if err := decodeStrictJSON(data, &req); err != nil {
				s.reply(w, &userError{message: "Invalid certificate upload payload."})
				return
			}
			s.reply(w, s.app.AddClientCert(req.Filename, req.PEM, req.DataBase64))
		}
	case "/api/client/certs/trust":
		if data, ok := readJSONBody(w, r, bodyLimit); ok {
			var req struct {
				ID string `json:"id"`
			}
			if err := decodeStrictJSON(data, &req); err != nil {
				s.reply(w, &userError{message: "Invalid request payload."})
				return
			}
			s.reply(w, s.app.TrustClientCert(req.ID))
		}
	case "/api/client/certs/remove":
		if data, ok := readJSONBody(w, r, bodyLimit); ok {
			var req struct {
				ID string `json:"id"`
			}
			if err := decodeStrictJSON(data, &req); err != nil {
				s.reply(w, &userError{message: "Invalid request payload."})
				return
			}
			s.reply(w, s.app.RemoveClientCert(req.ID))
		}
	default:
		s.serveAsset(w, r, strings.TrimPrefix(r.URL.Path, "/"))
	}
}

func (s *server) authorize(r *http.Request) error {
	localhost := "localhost:" + strconv.Itoa(s.port)
	host := strings.ToLower(r.Host)
	if r.URL.IsAbs() || (host != s.address && host != localhost) {
		return errors.New("wrong Host header")
	}
	safe := r.Method == http.MethodGet || r.Method == http.MethodHead
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && strings.ToLower(origins[0]) != "http://"+host) || (!safe && len(origins) == 0) {
		return errors.New("cross-origin requests are not allowed")
	}
	sites := r.Header.Values("Sec-Fetch-Site")
	navigation := safe && (r.URL.Path == "/" || r.URL.Path == "/api/ca/download") && r.Header.Get("Sec-Fetch-Mode") == "navigate"
	if len(sites) > 1 || (len(sites) == 1 && sites[0] != "same-origin" && sites[0] != "none" && !navigation) {
		return errors.New("cross-site requests are not allowed")
	}
	if !safe {
		tokens := r.Header.Values(tokenHeader)
		if len(tokens) != 1 || subtle.ConstantTimeCompare([]byte(tokens[0]), []byte(s.token)) != 1 {
			return errors.New("missing or invalid token — reload the page")
		}
	}
	return nil
}

func requireMethod(w http.ResponseWriter, r *http.Request, want string) bool {
	if r.Method == want {
		return true
	}
	w.Header().Set("Allow", want)
	fail(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	return false
}

func readJSONBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	if !requireMethod(w, r, http.MethodPost) {
		return nil, false
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		if t, _, err := mime.ParseMediaType(ct); err != nil || t != "application/json" {
			fail(w, http.StatusUnsupportedMediaType, errors.New("Content-Type must be application/json"))
			return nil, false
		}
	} else {
		fail(w, http.StatusUnsupportedMediaType, errors.New("Content-Type must be application/json"))
		return nil, false
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		fail(w, http.StatusRequestEntityTooLarge, errors.New("request body is too large"))
		return nil, false
	}
	if err != nil {
		fail(w, http.StatusBadRequest, errors.New("failed to read request body"))
		return nil, false
	}
	return data, true
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func (s *server) serveAsset(w http.ResponseWriter, r *http.Request, name string) {
	if name == "" {
		name = "index.html"
	}
	ct, ok := staticAssets[name]
	if !ok || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		fail(w, http.StatusNotFound, errors.New("not found"))
		return
	}
	if s.app.opts.Assets == nil {
		fail(w, http.StatusNotFound, errors.New("assets unavailable"))
		return
	}
	data, err := fs.ReadFile(s.app.opts.Assets, name)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	if name == "index.html" {
		data = bytes.ReplaceAll(data, []byte(tokenMark), []byte(s.token))
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

func (s *server) events(w http.ResponseWriter, r *http.Request) {
	if s.streams.Add(1) > maxStreams {
		s.streams.Add(-1)
		fail(w, http.StatusServiceUnavailable, errors.New("too many open pages"))
		return
	}
	defer s.streams.Add(-1)

	changed, cancel := s.app.hub.subscribe()
	defer cancel()

	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})

	write := func(text []byte) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(eventTimeout))
		_, err := w.Write(text)
		return err == nil && rc.Flush() == nil
	}
	sendEvent := func(name string, v any) bool {
		data, err := json.Marshal(v)
		if err != nil {
			return false
		}
		return write(fmt.Appendf(nil, "event: %s\ndata: %s\n\n", name, data))
	}

	type logEvent struct {
		First bool      `json:"first"`
		Lines []logLine `json:"lines"`
	}

	beat := time.NewTicker(eventBeat)
	defer beat.Stop()
	var lastState []byte
	var lastLine uint64

	for first := true; ; first = false {
		stateBytes, err := json.Marshal(s.app.State())
		if err != nil {
			return
		}
		if !bytes.Equal(stateBytes, lastState) {
			if !write(fmt.Appendf(nil, "event: state\ndata: %s\n\n", stateBytes)) {
				return
			}
			lastState = stateBytes
		}
		if lines := s.app.logs.after(lastLine); first || len(lines) > 0 {
			if !sendEvent("log", logEvent{First: first, Lines: lines}) {
				return
			}
			if len(lines) > 0 {
				lastLine = lines[len(lines)-1].N
			}
		}
		select {
		case <-r.Context().Done():
			return
		case <-beat.C:
			if !write([]byte(": ping\n\n")) {
				return
			}
		case <-changed:
			select {
			case <-r.Context().Done():
				return
			case <-time.After(eventPause):
			}
		}
	}
}

func (s *server) reply(w http.ResponseWriter, err error) {
	var ue *userError
	switch {
	case err == nil:
		sendJSON(w, http.StatusOK, s.app.State())
	case errors.As(err, &ue):
		code := ue.status
		if code == 0 {
			code = http.StatusBadRequest
		}
		sendJSON(w, code, errorReply{Error: ue.message, Field: ue.field})
	default:
		s.app.logf("ERROR", "Request failed: %v", err)
		sendJSON(w, http.StatusInternalServerError, errorReply{Error: err.Error()})
	}
}

type errorReply struct {
	Error string `json:"error"`
	Field string `json:"field,omitempty"`
}

func fail(w http.ResponseWriter, status int, err error) {
	sendJSON(w, status, errorReply{Error: err.Error()})
}

func sendJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		status = http.StatusInternalServerError
		data = []byte(`{"error":"failed to encode response"}`)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
