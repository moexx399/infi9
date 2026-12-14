package ui

import (
	"context"

	"github.com/moexx399/infi9/internal/infisical"
	"github.com/rivo/tview"
)

// tableView is the shared base of every table-backed view.
type tableView struct {
	a       *App
	t       *resTable
	name    string
	loaded  bool
	loading bool
	gen     int
	acts    []action
	// fetch loads data off the UI goroutine and returns a func that applies
	// it on the UI goroutine. Views without remote data set static instead.
	fetch     func(ctx context.Context, api infisical.API) (func(), error)
	static    func() []row
	afterLoad func()
	onShow    func()
	// onHide runs when the view leaves the stack (drop revealed values).
	onHide func()
}

func (v *tableView) removed() {
	if v.onHide != nil {
		v.onHide()
	}
}

func newTableView(a *App, name, title string) *tableView {
	return &tableView{a: a, t: newResTable(title), name: name}
}

func (v *tableView) crumb() string              { return v.name }
func (v *tableView) primitive() tview.Primitive { return v.t }
func (v *tableView) actions() []action          { return v.acts }
func (v *tableView) setFilter(f string)         { v.t.setFilter(f) }
func (v *tableView) filterText() string         { return v.t.filter }

func (v *tableView) activate() {
	if v.onShow != nil {
		v.onShow()
	}
	if !v.loaded && !v.loading {
		v.reload()
	}
}

func (v *tableView) autoReload() {
	if v.loaded && !v.loading {
		v.reload()
	}
}

func (v *tableView) reload() {
	if v.static != nil {
		v.t.setRows(v.static())
		v.loaded = true
		if v.afterLoad != nil {
			v.afterLoad()
		}
		return
	}
	v.gen++
	g := v.gen
	v.loading = true
	v.t.setState("loading…")
	v.a.load(func(ctx context.Context, api infisical.API) (func(), error) {
		apply, err := v.fetch(ctx, api)
		if err != nil || apply == nil {
			return nil, err
		}
		return func() {
			if g == v.gen {
				apply()
			}
		}, nil
	}, func(err error) {
		if g != v.gen {
			return
		}
		v.loading = false
		if err != nil {
			v.t.setState("error")
			return
		}
		v.loaded = true
		v.t.setState("")
		if v.afterLoad != nil {
			v.afterLoad()
		}
	})
}
