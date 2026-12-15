// Package clipboard copies secret values to the system clipboard, falling
// back to the terminal's OSC 52 sequence (which also works over SSH), and
// clears the system clipboard again after a timeout.
package clipboard

import (
	"sync"
	"time"

	"github.com/atotto/clipboard"
)

// Method says how a value was copied.
type Method string

// Copy methods.
const (
	System Method = "system clipboard"
	OSC52  Method = "terminal (OSC 52)"
)

// Clipboard copies values. The zero value is not usable; use New.
type Clipboard struct {
	// osc52 writes via the terminal; nil disables the fallback.
	osc52      func([]byte)
	clearAfter time.Duration

	read  func() (string, error)
	write func(string) error

	mu      sync.Mutex
	timer   *time.Timer
	pending string
}

// New returns a Clipboard. osc52 is called when no system clipboard is
// available. clearAfter <= 0 disables auto-clear.
func New(osc52 func([]byte), clearAfter time.Duration) *Clipboard {
	c := &Clipboard{osc52: osc52, clearAfter: clearAfter, read: clipboard.ReadAll, write: clipboard.WriteAll}
	if clipboard.Unsupported {
		c.read, c.write = nil, nil
	}
	return c
}

// NewOSC52Only returns a Clipboard that only uses the terminal (no system
// clipboard, no auto-clear). Useful for tests and SSH sessions.
func NewOSC52Only(osc52 func([]byte)) *Clipboard { return &Clipboard{osc52: osc52} }

// Copy puts value on the clipboard. cleared reports whether an auto-clear is
// scheduled.
func (c *Clipboard) Copy(value string) (m Method, cleared bool, err error) {
	if c.write != nil {
		if err = c.write(value); err == nil {
			c.scheduleClear(value)
			return System, c.clearAfter > 0, nil
		}
	}
	if c.osc52 != nil {
		c.osc52([]byte(value))
		return OSC52, false, nil
	}
	return "", false, err
}

// CopyPlain puts non-secret text (e.g. a diagram) on the clipboard without
// scheduling an auto-clear.
func (c *Clipboard) CopyPlain(value string) (m Method, err error) {
	if c.write != nil {
		if err = c.write(value); err == nil {
			return System, nil
		}
	}
	if c.osc52 != nil {
		c.osc52([]byte(value))
		return OSC52, nil
	}
	return "", err
}

func (c *Clipboard) scheduleClear(value string) {
	if c.clearAfter <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
	}
	c.pending = value
	c.timer = time.AfterFunc(c.clearAfter, func() { c.clearIf(value) })
}

// Close clears a pending value immediately (if still on the clipboard).
func (c *Clipboard) Close() {
	c.mu.Lock()
	t, v := c.timer, c.pending
	c.timer, c.pending = nil, ""
	c.mu.Unlock()
	// Stop reports true when the timer had not fired yet: clear now instead.
	if t != nil && t.Stop() {
		c.clearIf(v)
	}
}

func (c *Clipboard) clearIf(value string) {
	if c.read == nil || c.write == nil {
		return
	}
	// Only clear if the user has not copied something else since.
	if cur, err := c.read(); err == nil && cur == value {
		_ = c.write("")
	}
}
