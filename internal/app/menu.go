package app

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"reflect"
	"time"
)

// menu communicates with the macOS menu bar shell over NDJSON stdin/stdout.
// When stdin reaches EOF (menu bar app exited or crashed), the backend shuts down.
type menu struct {
	app    *App
	out    io.Writer
	errors chan string
}

type menuCommand struct {
	Cmd string `json:"cmd"`
}

type menuStatus struct {
	Mode          string `json:"mode"`
	ServerRunning bool   `json:"serverRunning"`
	PrimaryURL    string `json:"primaryUrl,omitempty"`
	Target        string `json:"target,omitempty"`
	CATrusted     bool   `json:"caTrusted"`
	ClientCount   int    `json:"clientCount"`
	Autostart     bool   `json:"autostart"`
	ServerError   string `json:"serverError,omitempty"`
}

const menuPause = 200 * time.Millisecond

func (m *menu) write(ctx context.Context, quit context.CancelFunc, url string) {
	defer quit()
	send := func(v any) bool {
		line, err := json.Marshal(v)
		if err == nil {
			_, err = m.out.Write(append(line, '\n'))
		}
		return err == nil
	}
	changed, cancel := m.app.hub.subscribe()
	defer cancel()

	if !send(map[string]string{"url": url}) {
		return
	}

	var last menuStatus
	first := true
	for {
		s := m.app.State()
		next := menuStatus{
			Mode:          s.Mode,
			ServerRunning: s.Server.Running,
			PrimaryURL:    s.Server.PrimaryURL,
			Target:        s.Server.Target,
			CATrusted:     s.CA.Trusted,
			ClientCount:   len(s.ClientCerts),
			Autostart:     s.Autostart,
			ServerError:   s.Server.Error,
		}
		if first || !reflect.DeepEqual(next, last) {
			if !send(map[string]any{"status": next}) {
				return
			}
			last = next
			first = false
		}
		select {
		case <-ctx.Done():
			return
		case text := <-m.errors:
			if !send(map[string]string{"error": text}) {
				return
			}
		case <-changed:
			select {
			case <-ctx.Done():
				return
			case <-time.After(menuPause):
			}
		}
	}
}

func (m *menu) read(in io.Reader, quit context.CancelFunc) {
	defer quit()
	lines := bufio.NewScanner(in)
	lines.Buffer(nil, 64<<10)
	for lines.Scan() {
		if len(lines.Bytes()) == 0 {
			continue
		}
		var c menuCommand
		if json.Unmarshal(lines.Bytes(), &c) != nil {
			continue
		}
		if c.Cmd == "quit" {
			return
		}
	}
}

// MenuError writes a fatal startup error to the menu bar pipe.
func MenuError(out io.Writer, err error) {
	if line, mErr := json.Marshal(map[string]string{"error": err.Error()}); mErr == nil {
		_, _ = out.Write(append(line, '\n'))
	}
}
