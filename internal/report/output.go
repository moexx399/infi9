package report

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/moexx399/infi9/internal/termtext"
)

// WriteText prints a human-readable report: a summary per check, then the
// problems. Healthy items are omitted unless verbose. Text from the servers is
// cleaned here, not in the Report, so JSON keeps the original values.
func WriteText(w io.Writer, r Report, verbose bool) error {
	crit, warn := r.Counts()
	fmt.Fprintf(w, "infi9 report for %s (%s) at %s: %s, %d critical, %d warning\n\n",
		termtext.Clean(r.Context), termtext.Clean(r.Host), r.Generated.Local().Format("2006-01-02 15:04"), strings.ToUpper(r.Severity.String()), crit, warn)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CHECK\tSTATUS\tPROBLEMS\tCHECKED\tNOTES")
	for _, c := range r.Checks {
		var notes []string
		if c.Error != "" {
			notes = append(notes, "error: "+c.Error)
		}
		if len(c.Skipped) > 0 {
			notes = append(notes, "not readable: "+strings.Join(c.Skipped, ", "))
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\n", c.Name, c.Severity, c.Problems, c.Checked, termtext.Clean(strings.Join(notes, "; ")))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	items := r.Items
	if !verbose {
		items = nil
		for _, it := range r.Items {
			if it.Severity > OK {
				items = append(items, it)
			}
		}
	}
	if len(items) == 0 {
		fmt.Fprintln(w, "\nNo problems found.")
		return nil
	}
	fmt.Fprintln(w)
	tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEVERITY\tCHECK\tKIND\tNAME\tWHERE\tWHEN\tDETAIL")
	for _, it := range items {
		when := ""
		if !it.At.IsZero() {
			when = relTime(it.At, r.Generated)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", it.Severity, it.Check, termtext.Clean(it.Kind), termtext.Clean(it.Name), termtext.Clean(it.Where), when, oneLine(termtext.Clean(it.Detail), 90))
	}
	return tw.Flush()
}

// WriteJSON prints the report as indented JSON.
func WriteJSON(w io.Writer, r Report) error {
	return termtext.WriteJSON(w, r, "  ")
}

// StatusOptions shapes the one-line status.
type StatusOptions struct {
	Label string // prefix, default "infi9"
	Tmux  bool   // add #[fg=...] color codes
	Stale bool   // the report is older than wanted (refresh failed)
}

// StatusLine renders a compact status for tmux or other status bars, e.g.
// "infi9 ✗2 ⚠3", "infi9 ✓" or "infi9 ?" when nothing could be checked.
func StatusLine(r *Report, o StatusOptions) string {
	label := o.Label
	if label == "" {
		label = "infi9"
	}
	color := func(c, s string) string {
		if !o.Tmux {
			return s
		}
		return "#[fg=" + c + "]" + s + "#[default]"
	}
	if r == nil {
		return color("colour244", label+" ?")
	}
	crit, warn := r.Counts()
	var parts []string
	if crit > 0 {
		parts = append(parts, color("red,bold", fmt.Sprintf("✗%d", crit)))
	}
	if warn > 0 {
		parts = append(parts, color("yellow", fmt.Sprintf("⚠%d", warn)))
	}
	unknown := false
	for _, c := range r.Checks {
		if c.Severity == Unknown {
			unknown = true
		}
	}
	if unknown {
		parts = append(parts, color("colour244", "?"))
	}
	if len(parts) == 0 {
		parts = append(parts, color("green", "✓"))
	}
	s := label + " " + strings.Join(parts, " ")
	if o.Stale {
		s += color("colour244", "~")
	}
	return s
}

// Summary is a one-line plain summary of the problems by check.
func Summary(r Report) string {
	counts := map[string]int{}
	for _, it := range r.Items {
		if it.Severity > OK {
			counts[it.Check]++
		}
	}
	if len(counts) == 0 {
		return "no problems"
	}
	var parts []string
	for _, c := range AllChecks {
		if counts[c] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[c], c))
		}
	}
	return strings.Join(parts, ", ")
}

// ---- cache, so status bars polling every few seconds don't hit the API ----

// Cache stores reports on disk (0600) keyed by context and options.
type Cache struct {
	Dir string
	TTL time.Duration
}

// DefaultCacheDir is $XDG_CACHE_HOME/infi9 (or the OS equivalent).
func DefaultCacheDir() string {
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "infi9")
	}
	return filepath.Join(os.TempDir(), "infi9-"+fmt.Sprint(os.Getuid()))
}

// Key identifies a cache entry.
func Key(context string, o Options) string {
	checks := append([]string(nil), o.Checks...)
	sort.Strings(checks)
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%d", context, strings.Join(checks, ","), o.Window, o.Critical)))
	return hex.EncodeToString(sum[:8])
}

func (c Cache) path(key string) string { return filepath.Join(c.Dir, "report-"+key+".json") }

// Load returns the cached report and its age.
func (c Cache) Load(key string) (*Report, time.Duration, error) {
	b, err := os.ReadFile(c.path(key))
	if err != nil {
		return nil, 0, err
	}
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, 0, err
	}
	return &r, time.Since(r.Generated), nil
}

// Save writes a report atomically.
func (c Cache) Save(key string, r Report) error {
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(c.Dir, "report-*.tmp")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), c.path(key))
}

// ErrBusy means another process is refreshing the same report.
var ErrBusy = errors.New("another infi9 is refreshing this report")

// Get returns a fresh-enough report, running produce when the cache is
// older than TTL. Only one process refreshes at a time; the others get the
// stale report (stale=true) or ErrBusy if there is none.
func (c Cache) Get(ctx context.Context, key string, produce func(context.Context) (Report, error)) (r *Report, stale bool, err error) {
	cached, age, _ := c.Load(key)
	if cached != nil && age < c.TTL {
		return cached, false, nil
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return cached, cached != nil, err
	}
	lock := c.path(key) + ".lock"
	f, lerr := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if lerr != nil {
		// Break locks left by a crashed run.
		if fi, err := os.Stat(lock); err == nil && time.Since(fi.ModTime()) > 5*time.Minute {
			os.Remove(lock)
			f, lerr = os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		}
	}
	if lerr != nil {
		if cached != nil {
			return cached, true, nil
		}
		return nil, false, ErrBusy
	}
	f.Close()
	defer os.Remove(lock)
	fresh, err := produce(ctx)
	if err != nil {
		return cached, cached != nil, err
	}
	if err := c.Save(key, fresh); err != nil {
		return &fresh, false, err
	}
	return &fresh, false, nil
}

func relTime(t, now time.Time) string {
	d := t.Sub(now)
	neg := d < 0
	if neg {
		d = -d
	}
	var s string
	switch {
	case d < time.Hour:
		s = fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		s = fmt.Sprintf("%dh", int(d.Hours()))
	default:
		s = fmt.Sprintf("%dd", int(d.Hours()/24))
	}
	if neg {
		return s + " ago"
	}
	return "in " + s
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if max > 0 && len([]rune(s)) > max {
		return string([]rune(s)[:max-1]) + "…"
	}
	return s
}
