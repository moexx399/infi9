package ui

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// infoView is a scrollable, read-only detail view (describe screens).
type infoView struct {
	a      *App
	tv     *tview.TextView
	name   string
	acts   []action
	render func() string // builds the text; called on every refresh
	load   func()        // optional fetch, run on first activation and on reload
	loaded bool
}

func newInfoView(a *App, crumb, title string) *infoView {
	v := &infoView{a: a, tv: tview.NewTextView(), name: crumb}
	v.tv.SetDynamicColors(true).SetWrap(true).SetScrollable(true)
	v.tv.SetBorder(true).SetBorderColor(colBorderFocus).SetBorderPadding(0, 0, 1, 1)
	v.tv.SetTitle(" " + title + " ")
	return v
}

func (v *infoView) crumb() string              { return v.name }
func (v *infoView) primitive() tview.Primitive { return v.tv }
func (v *infoView) actions() []action          { return v.acts }
func (v *infoView) setFilter(string)           {}
func (v *infoView) filterText() string         { return "" }

func (v *infoView) activate() {
	v.refresh()
	if !v.loaded {
		v.loaded = true
		if v.load != nil {
			v.load()
		}
	}
}

func (v *infoView) reload() {
	if v.load != nil {
		v.load()
	}
}

func (v *infoView) refresh() {
	if v.render != nil {
		row, col := v.tv.GetScrollOffset()
		v.tv.SetText(v.render())
		v.tv.ScrollTo(row, col)
	}
}

// fields builds aligned "Label: value" text. Values are escaped.
type fields struct{ b strings.Builder }

func newFields() *fields { return &fields{} }

func (f *fields) add(label, value string) { f.addColored(label, value, colInfoValue) }

func (f *fields) addColored(label, value string, c tcell.Color) {
	if label != "" {
		label += ":" // continuation lines of a list get no label
	}
	fmt.Fprintf(&f.b, "%s%-16s %s%s\n", tag(colInfoLabel), label, tag(c), tview.Escape(value))
}

func (f *fields) section(name string) {
	fmt.Fprintf(&f.b, "\n%s%s\n", tag(colInfoLabel), strings.ToUpper(name))
}

// raw appends pre-formatted (already escaped) text.
func (f *fields) raw(s string) { f.b.WriteString(s + "\n") }

func (f *fields) String() string { return f.b.String() }
