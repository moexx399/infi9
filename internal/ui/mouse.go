package ui

import (
	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// onMouse adds k9s-like mouse behavior on top of tview's: double-click
// opens the row (like enter) and clicking a breadcrumb goes back to it.
// Scrolling and single-click selection come from tview.
func (a *App) onMouse(ev *tcell.EventMouse, act tview.MouseAction) (*tcell.EventMouse, tview.MouseAction) {
	if ev == nil || a.prompt.active() {
		return ev, act
	}
	x, y := ev.Position()
	switch act {
	case tview.MouseLeftClick:
		if a.crumbs.InRect(x, y) {
			cx, _, _, _ := a.crumbs.GetInnerRect()
			if i := a.crumbAt(x - cx); i >= 0 {
				for len(a.stack) > i+1 {
					a.pop()
				}
			}
			return nil, act
		}
	case tview.MouseLeftDoubleClick:
		if !a.pages.InRect(x, y) {
			return ev, act
		}
		v := a.top()
		if v == nil {
			return ev, act
		}
		if t := tableOf(v); t != nil {
			// The first click selected the row; ignore double-clicks on
			// the header row or empty space below the rows.
			row, _ := t.CellAt(x, y)
			if row < 1 {
				return nil, act
			}
		}
		for _, ac := range v.actions() {
			if ac.key == tcell.KeyEnter && ac.fn != nil {
				ac.fn()
				return nil, act
			}
		}
	}
	return ev, act
}

// crumbAt maps a column in the breadcrumb bar to a stack index (-1: none).
func (a *App) crumbAt(col int) int {
	pos := 0
	for i, v := range a.stack {
		w := tview.TaggedStringWidth(tview.Escape(v.crumb())) + 3 // "<" + name + "> "
		if col >= pos && col < pos+w-1 {
			return i
		}
		pos += w
	}
	return -1
}
