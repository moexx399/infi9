package ui

import (
	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// action is a key binding shown in the header menu.
type action struct {
	key    tcell.Key // tcell.KeyRune for printable keys
	r      rune
	label  string // shown as <label>
	desc   string
	fn     func()
	hidden bool // bound, but not shown in the menu
	num    bool // rendered in the number-key color
}

func runeAct(r rune, desc string, fn func()) action {
	return action{key: tcell.KeyRune, r: r, label: string(r), desc: desc, fn: fn}
}

func keyAct(k tcell.Key, label, desc string, fn func()) action {
	return action{key: k, label: label, desc: desc, fn: fn}
}

func (a action) matches(ev *tcell.EventKey) bool {
	if a.key == tcell.KeyRune {
		return ev.Key() == tcell.KeyRune && ev.Rune() == a.r
	}
	return ev.Key() == a.key
}

// view is one screen on the navigation stack.
type view interface {
	// crumb is the breadcrumb label.
	crumb() string
	primitive() tview.Primitive
	actions() []action
	// activate is called when the view becomes the top of the stack. It
	// loads data the first time.
	activate()
	// reload re-fetches data.
	reload()
	// setFilter applies the / filter; views without tables ignore it.
	setFilter(string)
	filterText() string
}
