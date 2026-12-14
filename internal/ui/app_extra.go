package ui

import "github.com/gdamore/tcell/v2"

// readOnly reports whether state-changing actions are disabled.
func (a *App) readOnly() bool { return a.opts.ReadOnly || a.ctx.ReadOnly }

// pluginMatches checks a plugin action against a key event, honoring
// modifiers (alt-x) that plain actions ignore.
func (a *App) pluginMatches(act action, ev *tcell.EventKey) bool {
	for _, p := range a.plugins {
		if p.Name == act.desc && p.spec.key == act.key && p.spec.r == act.r {
			return p.spec.matches(ev)
		}
	}
	return act.matches(ev)
}
