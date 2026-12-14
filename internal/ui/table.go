package ui

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

type column struct {
	name   string
	right  bool // right-align (numbers)
	expand int
	max    int
}

type row struct {
	key   string // stable identity, used to keep the selection across reloads
	cells []string
	color tcell.Color
	ref   any
}

// resTable is a k9s-style resource table: fixed header, full-row cursor,
// regex filter and a "Title(scope)[count]" border title.
type resTable struct {
	*tview.Table
	cols   []column
	rows   []row
	shown  []int
	filter string
	title  string
	scope  string
	state  string // shown instead of rows: "loading", an error, ...
}

func newResTable(title string) *resTable {
	t := &resTable{Table: tview.NewTable(), title: title}
	t.SetFixed(1, 0).SetSelectable(true, false).SetSeparator(' ')
	t.SetSelectedStyle(tcell.StyleDefault.Background(colCursorBg).Foreground(colCursorFg).Attributes(tcell.AttrBold))
	t.SetBorder(true).SetBorderColor(colBorder).SetBorderPadding(0, 0, 1, 1)
	t.SetBackgroundColor(colBg)
	t.SetFocusFunc(func() { t.SetBorderColor(colBorderFocus) })
	t.SetBlurFunc(func() { t.SetBorderColor(colBorder) })
	return t
}

func (t *resTable) setColumns(cols ...column) { t.cols = cols }

// setRows replaces the data, keeping the cursor on the same key if present.
func (t *resTable) setRows(rows []row) {
	sel, _ := t.selected()
	t.rows = rows
	t.state = ""
	t.render(sel.key)
}

func (t *resTable) setState(s string) {
	t.state = s
	t.updateTitle()
}

func (t *resTable) setFilter(f string) {
	sel, _ := t.selected()
	t.filter = f
	t.render(sel.key)
}

func (t *resTable) setScope(s string) {
	t.scope = s
	t.updateTitle()
}

// matcher builds a case-insensitive regex filter; "!" negates it. Invalid
// regexes fall back to a substring match.
func matcher(f string) func(string) bool {
	if f == "" {
		return func(string) bool { return true }
	}
	neg := strings.HasPrefix(f, "!")
	if neg {
		f = f[1:]
	}
	var m func(string) bool
	if re, err := regexp.Compile("(?i)" + f); err == nil {
		m = re.MatchString
	} else {
		lf := strings.ToLower(f)
		m = func(s string) bool { return strings.Contains(strings.ToLower(s), lf) }
	}
	if neg {
		return func(s string) bool { return !m(s) }
	}
	return m
}

func (t *resTable) render(keepKey string) {
	t.Clear()
	for c, col := range t.cols {
		cell := tview.NewTableCell(pad(col.name, c, len(t.cols))).SetTextColor(colHeader).SetAttributes(tcell.AttrBold).
			SetSelectable(false).SetExpansion(col.expand)
		if col.right {
			cell.SetAlign(tview.AlignRight)
		}
		t.SetCell(0, c, cell)
	}
	match := matcher(t.filter)
	t.shown = t.shown[:0]
	for i, r := range t.rows {
		if match(strings.Join(r.cells, " ")) {
			t.shown = append(t.shown, i)
		}
	}
	selRow := 1
	for n, i := range t.shown {
		r := t.rows[i]
		color := r.color
		if color == 0 {
			color = colRow
		}
		for c := range t.cols {
			text := ""
			if c < len(r.cells) {
				text = r.cells[c]
			}
			cell := tview.NewTableCell(pad(tview.Escape(text), c, len(t.cols))).SetTextColor(color).SetExpansion(t.cols[c].expand)
			if t.cols[c].max > 0 {
				cell.SetMaxWidth(t.cols[c].max)
			}
			if t.cols[c].right {
				cell.SetAlign(tview.AlignRight)
			}
			t.SetCell(n+1, c, cell)
		}
		if keepKey != "" && r.key == keepKey {
			selRow = n + 1
		}
	}
	if len(t.shown) > 0 {
		t.Select(selRow, 0)
	}
	t.updateTitle()
}

func (t *resTable) updateTitle() {
	var b strings.Builder
	fmt.Fprintf(&b, " %s%s", tag(colTitle), t.title)
	if t.scope != "" {
		fmt.Fprintf(&b, "%s(%s)", tag(colTitleScope), tview.Escape(t.scope))
	}
	switch {
	case t.state != "":
		fmt.Fprintf(&b, "%s[%s[]", tag(colCounter), tview.Escape(t.state))
	case t.filter != "":
		fmt.Fprintf(&b, "%s[%d/%d[]", tag(colCounter), len(t.shown), len(t.rows))
	default:
		fmt.Fprintf(&b, "%s[%d[]", tag(colCounter), len(t.rows))
	}
	if t.filter != "" {
		fmt.Fprintf(&b, " %s</%s>", tag(colFilter), tview.Escape(t.filter))
	}
	b.WriteString(" ")
	t.SetTitle(b.String())
}

// selected returns the row under the cursor.
func (t *resTable) selected() (row, bool) {
	r, _ := t.GetSelection()
	if r < 1 || r-1 >= len(t.shown) {
		return row{}, false
	}
	return t.rows[t.shown[r-1]], true
}

// visibleRows returns the rows that pass the filter.
func (t *resTable) visibleRows() []row {
	out := make([]row, len(t.shown))
	for i, idx := range t.shown {
		out[i] = t.rows[idx]
	}
	return out
}

// selectKey moves the cursor to the row with key, if visible.
func (t *resTable) selectKey(key string) bool {
	for n, i := range t.shown {
		if t.rows[i].key == key {
			t.Select(n+1, 0)
			return true
		}
	}
	return false
}

// pad adds k9s-like spacing between columns.
func pad(s string, col, cols int) string {
	if col == cols-1 {
		return s
	}
	return s + "  "
}
