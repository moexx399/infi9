package ui

import (
	"fmt"
	"strings"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

// header is the k9s-style top area: context info, key menu and logo.
type header struct {
	*tview.Flex
	a    *App
	info *tview.TextView
	menu *tview.TextView
	logo *tview.TextView
}

func newHeader(a *App) *header {
	h := &header{
		Flex: tview.NewFlex(),
		a:    a,
		info: tview.NewTextView().SetDynamicColors(true).SetWrap(false),
		menu: tview.NewTextView().SetDynamicColors(true).SetWrap(false),
		logo: tview.NewTextView().SetDynamicColors(true).SetWrap(false).SetTextAlign(tview.AlignRight),
	}
	var lb strings.Builder
	for _, l := range logo {
		fmt.Fprintf(&lb, "%s%s\n", tag(colLogo), tview.Escape(l))
	}
	h.logo.SetText(lb.String())
	h.AddItem(h.info, 46, 0, false).AddItem(h.menu, 0, 1, false).AddItem(h.logo, len(logo[0])+2, 0, false)
	return h
}

func (h *header) update() {
	a := h.a
	line := func(label, value string) string {
		return fmt.Sprintf("%s%-10s %s%s\n", tag(colInfoLabel), label+":", tag(colInfoValue), value)
	}
	esc := tview.Escape
	var b strings.Builder
	ctx := esc(a.ctx.Name)
	if ctx == "" {
		ctx = "n/a"
	}
	if a.ctx.Danger {
		ctx = fmt.Sprintf("[%s:%s:b] %s [-:-:-]", colInfoValue.CSS(), colDanger.CSS(), ctx)
	}
	b.WriteString(line("Context", ctx))
	host := "n/a"
	if a.api != nil {
		host = a.api.Host()
	} else if a.ctx.Host != "" {
		host = a.ctx.Host
	}
	b.WriteString(line("Host", esc(oneLine(host, 34))))
	org := a.who.OrgName
	if org == "" {
		org = a.who.OrgSlug
	}
	if org == "" && a.who.OrgID != "" {
		org = a.who.OrgID
	}
	if org == "" {
		org = "n/a"
	}
	b.WriteString(line("Org", esc(oneLine(org, 34))))
	who := "n/a"
	switch {
	case a.connecting:
		who = tag(colWarn) + "connecting…"
	case a.who.Kind != "":
		name := a.who.Name
		if name == "" {
			name = a.who.ID
		}
		who = esc(oneLine(a.who.Kind+" "+name, 34))
	case a.api != nil:
		who = esc(a.ctx.Auth.Method)
	}
	b.WriteString(line("Identity", who))
	proj := "n/a"
	if a.project != nil {
		proj = esc(oneLine(a.project.Name, 24))
		if !isSecretProject(*a.project) {
			proj += tag(colDim) + " (" + typeLabel(a.project.Type) + ")"
		}
		if a.env != "" {
			proj += tag(colTitleScope) + " / " + esc(a.env)
		}
	}
	b.WriteString(line("Project", proj))
	rev := esc(a.opts.Version)
	if a.readOnly() {
		rev += tag(colWarn) + " read-only"
	}
	b.WriteString(line("infi9 Rev", rev))
	lat := "n/a"
	if a.api != nil && a.api.Latency() > 0 {
		lat = a.api.Latency().Round(1e6).String()
	}
	b.WriteString(line("Latency", lat))
	h.info.SetText(b.String())
	h.renderMenu()
}

func (h *header) renderMenu() {
	var acts []action
	if v := h.a.top(); v != nil {
		for _, act := range v.actions() {
			if !act.hidden {
				acts = append(acts, act)
			}
		}
	}
	if v := h.a.top(); v != nil {
		acts = append(acts, h.a.pluginActions(v)...)
	}
	acts = append(acts, h.a.globalActions()...)
	const rows = 6
	cols := (len(acts) + rows - 1) / rows
	cells := make([][]string, rows)
	for c := 0; c < cols; c++ {
		width := 0
		for r := 0; r < rows && c*rows+r < len(acts); r++ {
			act := acts[c*rows+r]
			if w := len(act.label) + len(act.desc) + 3; w > width {
				width = w
			}
		}
		for r := 0; r < rows; r++ {
			i := c*rows + r
			if i >= len(acts) {
				continue
			}
			act := acts[i]
			kc := colMenuKey
			if act.num {
				kc = colMenuNumKey
			}
			pad := width - len(act.label) - len(act.desc) - 3
			cells[r] = append(cells[r], fmt.Sprintf("%s<%s> %s%s%s  ", tag(kc), tview.Escape(act.label), tag(colMenuDesc), tview.Escape(act.desc), strings.Repeat(" ", pad)))
		}
	}
	var b strings.Builder
	for _, r := range cells {
		b.WriteString(strings.Join(r, "") + "\n")
	}
	h.menu.SetText(b.String())
}

type promptMode int

const (
	promptCommand promptMode = iota
	promptFilter
	promptInput
)

// prompt is the bordered command/filter bar that appears above the table.
type prompt struct {
	*tview.InputField
	a        *App
	mode     promptMode
	open_    bool
	onSubmit func(string)
	histIdx  int
}

func newPrompt(a *App) *prompt {
	p := &prompt{InputField: tview.NewInputField(), a: a}
	p.SetFieldBackgroundColor(colBg).SetFieldTextColor(colFg)
	p.SetBorder(true).SetBorderPadding(0, 0, 1, 1)
	p.SetChangedFunc(func(text string) {
		if p.mode == promptFilter {
			if v := a.top(); v != nil {
				v.setFilter(text)
			}
		}
	})
	p.SetDoneFunc(func(k tcell.Key) {
		text := strings.TrimSpace(p.GetText())
		mode := p.mode
		switch k {
		case tcell.KeyEnter:
			p.close()
			switch mode {
			case promptCommand:
				a.runCommand(text)
			case promptInput:
				if p.onSubmit != nil {
					p.onSubmit(text)
				}
			}
		case tcell.KeyEscape:
			p.close()
			if mode == promptFilter {
				if v := a.top(); v != nil {
					v.setFilter("")
				}
			}
		}
	})
	p.SetInputCapture(p.historyKey)
	p.SetAutocompleteFunc(p.complete)
	p.SetAutocompleteStyles(colBg, tcell.StyleDefault.Foreground(colRow).Background(colBg),
		tcell.StyleDefault.Foreground(colCursorFg).Background(colCursorBg))
	return p
}

func (p *prompt) active() bool { return p.open_ }

func (p *prompt) open(m promptMode) {
	p.mode = m
	p.open_ = true
	p.histIdx = -1
	p.SetText("")
	if m == promptFilter {
		p.SetBorderColor(colFilter)
		p.SetLabel("/ ").SetLabelColor(colFilter)
		if v := p.a.top(); v != nil {
			p.SetText(v.filterText())
		}
	} else {
		p.SetBorderColor(colTitle)
		p.SetLabel("> ").SetLabelColor(colTitleScope)
	}
	b := p.a.body
	b.Clear()
	b.AddItem(p, 3, 0, true).AddItem(p.a.pages, 0, 1, false)
	p.a.tv.SetFocus(p)
}

// ask shows a one-line input with a label and default value.
func (p *prompt) ask(label, def string, onSubmit func(string)) {
	p.onSubmit = onSubmit
	p.open(promptInput)
	p.SetBorderColor(colWarn)
	p.SetLabel(label).SetLabelColor(colWarn)
	p.SetText(def)
}

func (p *prompt) close() {
	p.open_ = false
	b := p.a.body
	b.Clear()
	b.AddItem(p.a.pages, 0, 1, true)
	if v := p.a.top(); v != nil {
		p.a.tv.SetFocus(v.primitive())
	}
}

func (p *prompt) complete(text string) []string {
	if p.mode != promptCommand || strings.TrimSpace(text) == "" {
		return nil
	}
	fields := strings.Fields(text)
	var out []string
	if len(fields) == 1 && !strings.HasSuffix(text, " ") {
		word := strings.ToLower(fields[0])
		for _, n := range commandNames() {
			if n == word {
				// An exact command: Enter must run it, not a longer suggestion.
				return nil
			}
		}
		for _, n := range commandNames() {
			if strings.HasPrefix(n, word) {
				out = append(out, n)
			}
		}
		return out
	}
	verb, arg := strings.ToLower(fields[0]), ""
	if len(fields) > 1 {
		arg = fields[1]
	}
	var cands []string
	switch verb {
	case "ctx", "context", "contexts":
		for _, c := range p.a.opts.Contexts {
			cands = append(cands, c.Name)
		}
	case "env", "envs", "environments", "e", "sec", "secret", "secrets", "s":
		if p.a.project != nil {
			for _, e := range p.a.project.Environments {
				cands = append(cands, e.Slug)
			}
		}
	}
	for _, c := range cands {
		if c == arg {
			return nil // exact match: let Enter run it
		}
	}
	for _, c := range cands {
		if strings.HasPrefix(c, arg) {
			out = append(out, fields[0]+" "+c)
		}
	}
	return out
}
