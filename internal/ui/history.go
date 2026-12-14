package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
)

const maxHistory = 100

// place is somewhere the user went: a secrets location or a command.
type place struct {
	Context string    `json:"context"`
	Command string    `json:"command,omitempty"`
	Project string    `json:"project,omitempty"` // slug
	Name    string    `json:"name,omitempty"`    // project display name
	Env     string    `json:"env,omitempty"`
	Path    string    `json:"path,omitempty"`
	At      time.Time `json:"at"`
}

func (p place) same(q place) bool {
	return p.Context == q.Context && p.Command == q.Command && p.Project == q.Project && p.Env == q.Env && p.Path == q.Path
}

func (p place) label() string {
	if p.Command != "" {
		return ":" + p.Command
	}
	return fmt.Sprintf("%s %s:%s", p.Name, p.Env, p.Path)
}

// history keeps recent places and command lines, persisted in StateDir.
type history struct {
	file     string
	Places   []place  `json:"places"`
	Commands []string `json:"commands"`
}

func loadHistory(dir string) *history {
	h := &history{}
	if dir == "" {
		return h
	}
	h.file = filepath.Join(dir, "history.json")
	if b, err := os.ReadFile(h.file); err == nil {
		_ = json.Unmarshal(b, h)
	}
	h.file = filepath.Join(dir, "history.json")
	return h
}

func (h *history) save() {
	if h.file == "" {
		return
	}
	b, err := json.Marshal(h)
	if err != nil {
		return
	}
	if os.MkdirAll(filepath.Dir(h.file), 0o700) != nil {
		return
	}
	tmp := h.file + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, h.file)
	}
}

func (h *history) addPlace(p place) {
	if len(h.Places) > 0 && h.Places[0].same(p) {
		h.Places[0].At = p.At
		return
	}
	out := []place{p}
	for _, q := range h.Places {
		if !q.same(p) && len(out) < maxHistory {
			out = append(out, q)
		}
	}
	h.Places = out
	h.save()
}

func (h *history) addCommand(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	out := []string{line}
	for _, c := range h.Commands {
		if c != line && len(out) < maxHistory {
			out = append(out, c)
		}
	}
	h.Commands = out
	h.save()
}

// commands that are not worth remembering as places.
var noHistory = map[string]bool{"history": true, "hist": true, "h": true, "q": true, "quit": true, "q!": true, "help": true, "?": true}

func (a *App) recordCommand(line string) {
	a.hist.addCommand(line)
	fields := strings.Fields(line)
	if len(fields) == 0 || noHistory[strings.ToLower(fields[0])] {
		return
	}
	switch strings.ToLower(fields[0]) {
	case "ctx", "context", "contexts", "proj", "project", "projects", "env", "envs", "sec", "secrets":
		return // these are recorded as places when the view opens
	}
	a.hist.addPlace(place{Context: a.ctx.Name, Command: line, At: time.Now()})
}

func (a *App) recordPlace(p *infisical.Project, env, path string) {
	if p == nil || env == "" || a.ctx.Name == "" {
		return
	}
	a.hist.addPlace(place{Context: a.ctx.Name, Project: p.Slug, Name: p.Name, Env: env, Path: pick(path, "/"), At: time.Now()})
}

func (a *App) goPlace(p place) {
	if p.Context != a.ctx.Name {
		a.flash(colWarn, "that place is in context "+p.Context+": switch with :ctx "+p.Context)
		return
	}
	if p.Command != "" {
		a.runCommand(p.Command)
		return
	}
	pv := newProjectsView(a, p.Project)
	pv.open, pv.openEnv, pv.openPath = p.Project, p.Env, p.Path
	a.resetStack(pv)
}

func newHistoryView(a *App) *tableView {
	v := newTableView(a, "history", "History")
	v.t.setScope(a.ctx.Name)
	v.t.setColumns(column{name: "#", right: true}, column{name: "PLACE", expand: 1}, column{name: "WHEN", right: true})
	var shown []place
	v.static = func() []row {
		shown = nil
		var rows []row
		for _, p := range a.hist.Places {
			if p.Context != a.ctx.Name {
				continue
			}
			shown = append(shown, p)
			color := tcell.Color(0)
			if p.Command != "" {
				color = colFolder
			}
			rows = append(rows, row{key: fmt.Sprint(len(shown) - 1), color: color, cells: []string{
				fmt.Sprint(len(shown)), p.label(), age(p.At) + " ago",
			}})
		}
		return rows
	}
	v.acts = []action{keyAct(tcell.KeyEnter, "enter", "Go", func() {
		if r, ok := v.t.selected(); ok {
			var i int
			fmt.Sscan(r.key, &i)
			if i < len(shown) {
				a.goPlace(shown[i])
			}
		}
	})}
	return v
}

// historyKey handles up/down in the command prompt.
func (p *prompt) historyKey(ev *tcell.EventKey) *tcell.EventKey {
	if p.mode != promptCommand {
		return ev
	}
	cmds := p.a.hist.Commands
	switch ev.Key() {
	case tcell.KeyUp:
		if p.histIdx+1 < len(cmds) && (p.histIdx >= 0 || p.GetText() == "") {
			p.histIdx++
			p.SetText(cmds[p.histIdx])
			return nil
		}
	case tcell.KeyDown:
		if p.histIdx > 0 {
			p.histIdx--
			p.SetText(cmds[p.histIdx])
			return nil
		}
		if p.histIdx == 0 {
			p.histIdx = -1
			p.SetText("")
			return nil
		}
	default:
		if ev.Key() != tcell.KeyEnter && ev.Key() != tcell.KeyTab {
			p.histIdx = -1
		}
	}
	return ev
}

// cacheCtx lets a fetch use cached metadata unless the user forced a
// reload; stats records whether anything came from the cache.
func (a *App) cacheCtx(ctx context.Context, stats *infisical.CacheStats) context.Context {
	if fresh, _ := ctx.Value(freshKey{}).(bool); fresh {
		return ctx
	}
	return infisical.UseCache(ctx, stats)
}

type freshKey struct{}

// cacheNote describes cache use for a flash message ("" when none).
func cacheNote(st *infisical.CacheStats) string {
	if st == nil || st.Hits == 0 {
		return ""
	}
	return fmt.Sprintf(" (cached %s ago; ctrl-r refreshes)", age(st.Oldest))
}
