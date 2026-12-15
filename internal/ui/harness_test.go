package ui

import (
	"context"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/config"
	"github.com/moexx399/infi9/internal/infisical"
)

type harness struct {
	t   *testing.T
	app *App
	sim tcell.SimulationScreen
	api *infisical.Fake
}

func start(t *testing.T, fake *infisical.Fake, mutate func(*Options)) *harness {
	t.Helper()
	sim := tcell.NewSimulationScreen("UTF-8")
	opts := Options{
		Version:  "test",
		Contexts: []config.Context{{Name: "demo", Host: "https://demo.infisical.local", Auth: config.Auth{Method: "token"}}, {Name: "other", Host: "eu", Auth: config.Auth{Method: "token"}, Danger: true}},
		Current:  "demo",
		Connect:  func(context.Context, config.Context) (infisical.API, error) { return fake, nil },
		Screen:   sim,
	}
	if mutate != nil {
		mutate(&opts)
	}
	app, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	sim.SetSize(160, 40)
	done := make(chan error, 1)
	go func() { done <- app.Run() }()
	t.Cleanup(func() {
		app.Stop()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("app did not stop")
		}
	})
	return &harness{t: t, app: app, sim: sim, api: fake}
}

// contents copies the screen on the UI goroutine; GetContents returns the
// simulator's live buffer, which the UI goroutine writes while drawing.
func (h *harness) contents() ([]tcell.SimCell, int, int) {
	var (
		cells []tcell.SimCell
		w, ht int
	)
	done := make(chan struct{})
	h.app.tv.QueueUpdate(func() {
		c, cw, ch := h.sim.GetContents()
		cells = make([]tcell.SimCell, len(c))
		for i, cell := range c {
			cells[i] = tcell.SimCell{Style: cell.Style, Runes: append([]rune(nil), cell.Runes...)}
		}
		w, ht = cw, ch
		close(done)
	})
	<-done
	return cells, w, ht
}

// text returns the screen as lines of text.
func (h *harness) text() string {
	cells, w, ht := h.contents()
	var b strings.Builder
	for y := 0; y < ht; y++ {
		for x := 0; x < w; x++ {
			c := cells[y*w+x]
			if len(c.Runes) == 0 {
				b.WriteByte(' ')
			} else {
				b.WriteString(string(c.Runes))
			}
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// selectedLine returns the screen line holding the cursor (cells drawn on
// the cursor background), or "".
func (h *harness) selectedLine() string {
	h.sync()
	cells, w, ht := h.contents()
	for y := 0; y < ht; y++ {
		var b strings.Builder
		hit := false
		for x := 0; x < w; x++ {
			c := cells[y*w+x]
			if _, bg, _ := c.Style.Decompose(); bg == colCursorBg {
				hit = true
			}
			if len(c.Runes) == 0 {
				b.WriteByte(' ')
			} else {
				b.WriteString(string(c.Runes))
			}
		}
		if hit {
			return b.String()
		}
	}
	return ""
}

// sync runs a no-op on the UI goroutine and waits for the redraw.
func (h *harness) sync() {
	done := make(chan struct{})
	h.app.tv.QueueUpdateDraw(func() { close(done) })
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		h.t.Fatal("UI goroutine stuck")
	}
}

func (h *harness) waitFor(substr string) {
	h.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		h.sync()
		if strings.Contains(h.text(), substr) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.t.Fatalf("timed out waiting for %q; screen:\n%s", substr, h.text())
}

func (h *harness) waitGone(substr string) {
	h.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		h.sync()
		if !strings.Contains(h.text(), substr) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.t.Fatalf("timed out waiting for %q to disappear; screen:\n%s", substr, h.text())
}

func (h *harness) key(k tcell.Key) {
	h.sim.InjectKey(k, 0, tcell.ModNone)
	h.sync()
}

func (h *harness) typ(s string) {
	for _, r := range s {
		h.sim.InjectKey(tcell.KeyRune, r, tcell.ModNone)
	}
	h.sync()
}

// snapshot writes the screen as HTML to $INFI9_SNAPSHOT_DIR/name.html, for
// README screenshots and eyeballing layout changes.
func (h *harness) snapshot(name string) {
	dir := os.Getenv("INFI9_SNAPSHOT_DIR")
	if dir == "" {
		return
	}
	h.sync()
	cells, w, ht := h.contents()
	var b strings.Builder
	b.WriteString(`<!doctype html><meta charset="utf-8"><style>body{margin:0;background:#000}pre{margin:0;padding:10px;font:14px/1.25 "Liberation Mono","DejaVu Sans Mono",monospace;background:#000}span{white-space:pre;display:inline-block;width:0.6em;overflow:hidden;vertical-align:top}</style><pre>`)
	for y := 0; y < ht; y++ {
		for x := 0; x < w; x++ {
			c := cells[y*w+x]
			fg, bg, attr := c.Style.Decompose()
			ch := " "
			if len(c.Runes) > 0 {
				ch = string(c.Runes)
			}
			css := func(col tcell.Color, def string) string {
				if col == tcell.ColorDefault || col == tcell.ColorReset {
					return def
				}
				r, g, bl := col.RGB()
				if r < 0 {
					return def
				}
				return fmt.Sprintf("#%02x%02x%02x", r, g, bl)
			}
			style := fmt.Sprintf("color:%s;background:%s", css(fg, "#ffffff"), css(bg, "#000000"))
			if attr&tcell.AttrBold != 0 {
				style += ";font-weight:bold"
			}
			fmt.Fprintf(&b, `<span style="%s">%s</span>`, style, html.EscapeString(ch))
		}
		b.WriteString("\n")
	}
	b.WriteString("</pre>")
	if err := os.WriteFile(filepath.Join(dir, name+".html"), []byte(b.String()), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// find returns the screen cell of the first occurrence of s (-1, -1 if
// absent). Each cell holds one rune, so rune offsets are columns.
func (h *harness) find(s string) (int, int) {
	for y, line := range strings.Split(h.text(), "\n") {
		r := []rune(line)
		if i := strings.Index(line, s); i >= 0 {
			return len([]rune(line[:i])), y
		}
		_ = r
	}
	return -1, -1
}
