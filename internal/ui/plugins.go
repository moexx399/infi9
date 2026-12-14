package ui

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
)

// Hotkey runs a command-bar line when a key is pressed, like k9s hotkeys.
type Hotkey struct {
	Key         string // e.g. "shift-p", "ctrl-k", "f2", "P"
	Command     string // command-bar line, e.g. "sec prod:/backend"
	Description string
}

// Plugin runs an external command for the selected item, like k9s plugins.
type Plugin struct {
	Name        string
	Key         string
	Scopes      []string // view kinds ("secrets", "certificates", ...) or "all"
	Command     string
	Args        []string // $INFI9_* variables are expanded
	Background  bool     // run without suspending the UI
	Confirm     bool
	Description string
}

type keySpec struct {
	key tcell.Key
	r   rune
	mod tcell.ModMask
}

// parseKey understands "x", "X", "shift-x", "ctrl-x", "alt-x" and "f1".."f12".
func parseKey(s string) (keySpec, error) {
	orig := s
	s = strings.TrimSpace(s)
	low := strings.ToLower(s)
	switch {
	case len([]rune(s)) == 1:
		return keySpec{key: tcell.KeyRune, r: []rune(s)[0]}, nil
	case strings.HasPrefix(low, "shift-") && len(s) == 7:
		return keySpec{key: tcell.KeyRune, r: []rune(strings.ToUpper(s[6:]))[0]}, nil
	case strings.HasPrefix(low, "ctrl-") && len(s) == 6 && low[5] >= 'a' && low[5] <= 'z':
		return keySpec{key: tcell.KeyCtrlA + tcell.Key(low[5]-'a')}, nil
	case strings.HasPrefix(low, "alt-") && len(s) == 5:
		return keySpec{key: tcell.KeyRune, r: rune(s[4]), mod: tcell.ModAlt}, nil
	case strings.HasPrefix(low, "f"):
		var n int
		if _, err := fmt.Sscanf(low, "f%d", &n); err == nil && n >= 1 && n <= 12 {
			return keySpec{key: tcell.KeyF1 + tcell.Key(n-1)}, nil
		}
	}
	return keySpec{}, fmt.Errorf("unsupported key %q (use x, shift-x, ctrl-x, alt-x or f1-f12)", orig)
}

func (k keySpec) matches(ev *tcell.EventKey) bool {
	if k.key == tcell.KeyRune {
		return ev.Key() == tcell.KeyRune && ev.Rune() == k.r && (k.mod == 0 || ev.Modifiers()&k.mod != 0)
	}
	return ev.Key() == k.key
}

func (k keySpec) label() string {
	switch {
	case k.key == tcell.KeyRune && k.mod == tcell.ModAlt:
		return "alt-" + string(k.r)
	case k.key == tcell.KeyRune && k.r >= 'A' && k.r <= 'Z':
		return "shift-" + strings.ToLower(string(k.r))
	case k.key == tcell.KeyRune:
		return string(k.r)
	case k.key >= tcell.KeyCtrlA && k.key <= tcell.KeyCtrlZ:
		return "ctrl-" + string(rune('a'+k.key-tcell.KeyCtrlA))
	case k.key >= tcell.KeyF1 && k.key <= tcell.KeyF12:
		return fmt.Sprintf("f%d", k.key-tcell.KeyF1+1)
	}
	return "?"
}

type boundHotkey struct {
	Hotkey
	spec keySpec
}

type boundPlugin struct {
	Plugin
	spec keySpec
}

// ValidateExtensions checks hotkey and plugin definitions.
func ValidateExtensions(hks []Hotkey, pls []Plugin) error {
	for _, h := range hks {
		if _, err := parseKey(h.Key); err != nil {
			return fmt.Errorf("hotkey %q: %w", h.Command, err)
		}
		if strings.TrimSpace(h.Command) == "" {
			return fmt.Errorf("hotkey %s: command is empty", h.Key)
		}
	}
	for _, p := range pls {
		if _, err := parseKey(p.Key); err != nil {
			return fmt.Errorf("plugin %q: %w", p.Name, err)
		}
		if p.Command == "" {
			return fmt.Errorf("plugin %q: command is empty", p.Name)
		}
	}
	return nil
}

func (a *App) bindExtensions() {
	for _, h := range a.opts.Hotkeys {
		if spec, err := parseKey(h.Key); err == nil {
			a.hotkeys = append(a.hotkeys, boundHotkey{h, spec})
		}
	}
	for _, p := range a.opts.Plugins {
		if spec, err := parseKey(p.Key); err == nil {
			a.plugins = append(a.plugins, boundPlugin{p, spec})
		}
	}
}

// viewKind names a view for plugin scopes.
func viewKind(v view) string {
	switch t := v.(type) {
	case *projectsView:
		return "projects"
	case *envsView:
		return "environments"
	case *secretsView:
		return "secrets"
	case *certsView:
		return "certificates"
	case *pamAccountsView:
		return "pam-accounts"
	case *envDiffView:
		return "diff"
	case *tableView:
		return strings.ToLower(t.t.title)
	}
	return ""
}

func (p boundPlugin) inScope(kind string) bool {
	if len(p.Scopes) == 0 {
		return true
	}
	for _, s := range p.Scopes {
		if s == "all" || strings.EqualFold(s, kind) {
			return true
		}
	}
	return false
}

// pluginActions returns the plugin key bindings for a view.
func (a *App) pluginActions(v view) []action {
	kind := viewKind(v)
	var out []action
	for _, p := range a.plugins {
		if !p.inScope(kind) {
			continue
		}
		p := p
		out = append(out, action{key: p.spec.key, r: p.spec.r, label: p.spec.label(), desc: p.Name, fn: func() { a.runPlugin(p, v) }})
	}
	return out
}

// pluginEnv describes the current scope and selection. Secret values are
// never included.
func (a *App) pluginEnv(v view) map[string]string {
	env := map[string]string{
		"INFI9_CONTEXT": a.ctx.Name,
		"INFI9_ENV":     a.env,
		"INFI9_PATH":    a.path,
		"INFI9_VIEW":    viewKind(v),
	}
	if a.api != nil {
		env["INFI9_HOST"] = a.api.Host()
	}
	if a.project != nil {
		env["INFI9_PROJECT_ID"] = a.project.ID
		env["INFI9_PROJECT_SLUG"] = a.project.Slug
		env["INFI9_PROJECT"] = a.project.Name
	}
	switch t := v.(type) {
	case *secretsView:
		if r, ok := t.t.selected(); ok {
			if name, isFolder := strings.CutPrefix(r.key, folderPrefix); isFolder {
				env["INFI9_FOLDER"] = infisical.JoinPath(t.path, name)
			} else {
				env["INFI9_KEY"] = r.key
			}
		}
	case *certsView:
		if c, ok := t.current(); ok {
			env["INFI9_CERT_ID"] = c.ID
			env["INFI9_CERT_CN"] = c.CommonName
			env["INFI9_CERT_SERIAL"] = c.SerialNumber
		}
	case *pamAccountsView:
		if acc, ok := t.current(); ok {
			env["INFI9_ACCOUNT"] = pamAccountPath(acc)
			env["INFI9_ACCOUNT_ID"] = acc.ID
		}
	}
	if tv := tableOf(v); tv != nil {
		if r, ok := tv.selected(); ok {
			env["INFI9_ROW_ID"] = r.key
			if len(r.cells) > 0 {
				env["INFI9_ROW"] = r.cells[0]
			}
		}
	}
	return env
}

func tableOf(v view) *resTable {
	switch t := v.(type) {
	case *tableView:
		return t.t
	case *projectsView:
		return t.t
	case *envsView:
		return t.t
	case *secretsView:
		return t.t
	case *certsView:
		return t.t
	case *pamAccountsView:
		return t.t
	case *envDiffView:
		return t.t
	}
	return nil
}

func (a *App) runPlugin(p boundPlugin, v view) {
	vars := a.pluginEnv(v)
	expand := func(s string) string {
		return os.Expand(s, func(k string) string {
			if val, ok := vars[k]; ok {
				return val
			}
			return os.Getenv(k)
		})
	}
	args := make([]string, len(p.Args))
	for i, s := range p.Args {
		args[i] = expand(s)
	}
	cmdName := expand(p.Command)
	start := func() {
		environ := os.Environ()
		for k, val := range vars {
			environ = append(environ, k+"="+val)
		}
		if p.Background {
			cmd := exec.Command(cmdName, args...)
			cmd.Env = environ
			if err := cmd.Start(); err != nil {
				a.flash(colErr, p.Name+": "+err.Error())
				return
			}
			go func() { _ = cmd.Wait() }()
			a.flash(colOK, p.Name+" started")
			return
		}
		run := a.opts.Exec
		if run == nil {
			run = func(name string, args []string) error { return a.runInTerminalEnv(name, args, environ) }
		}
		if err := run(cmdName, args); err != nil {
			a.flash(colWarn, fmt.Sprintf("%s: %v", p.Name, err))
		} else {
			a.flash(colOK, p.Name+" finished")
		}
	}
	if p.Confirm {
		a.prompt.ask(fmt.Sprintf("Run %s %s? (enter runs, esc cancels) ", cmdName, shellJoin(args)), "", func(string) { start() })
		return
	}
	start()
}
