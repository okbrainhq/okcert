package app

import (
	"sync"
	"time"
)

type logLine struct {
	N     uint64 `json:"n"`
	Time  string `json:"time"`
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

type logBuffer struct {
	mu    sync.Mutex
	max   int
	next  uint64
	lines []logLine
}

func newLogBuffer(max int) *logBuffer {
	return &logBuffer{max: max}
}

func (b *logBuffer) add(level, msg string) {
	b.mu.Lock()
	b.next++
	entry := logLine{
		N:     b.next,
		Time:  time.Now().Format("15:04:05"),
		Level: level,
		Msg:   msg,
	}
	b.lines = append(b.lines, entry)
	if len(b.lines) > b.max {
		b.lines = append([]logLine(nil), b.lines[len(b.lines)-b.max:]...)
	}
	b.mu.Unlock()
}

func (b *logBuffer) after(n uint64) []logLine {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.lines) == 0 {
		return nil
	}
	idx := 0
	for idx < len(b.lines) && b.lines[idx].N <= n {
		idx++
	}
	if idx >= len(b.lines) {
		return nil
	}
	out := make([]logLine, len(b.lines)-idx)
	copy(out, b.lines[idx:])
	return out
}

// hub broadcasts lightweight "something changed" signals to SSE and menu listeners.
type hub struct {
	mu   sync.Mutex
	subs map[chan struct{}]struct{}
}

func newHub() *hub {
	return &hub{subs: make(map[chan struct{}]struct{})}
}

func (h *hub) subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	cancel := func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}
	return ch, cancel
}

func (h *hub) notify() {
	h.mu.Lock()
	for ch := range h.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	h.mu.Unlock()
}
