package ui

import (
	"fmt"
	"strings"

	"github.com/rivo/tview"
)

// helpView lists every key binding, k9s style.
type helpView struct {
	tv *tview.TextView
}

func newHelpView(a *App) *helpView {
	v := &helpView{tv: tview.NewTextView().SetDynamicColors(true).SetScrollable(true).SetWrap(false)}
	v.tv.SetBorder(true).SetBorderColor(colBorderFocus).SetBorderPadding(0, 0, 1, 1)
	v.tv.SetTitle(fmt.Sprintf(" %sHelp ", tag(colTitle)))

	var b strings.Builder
	section := func(name string) { fmt.Fprintf(&b, "\n%s%s\n", tag(colInfoLabel), strings.ToUpper(name)) }
	key := func(k, desc string) {
		fmt.Fprintf(&b, "  %s%-12s %s%s\n", tag(colMenuKey), tview.Escape("<"+k+">"), tag(colMenuDesc), desc)
	}

	section("General")
	key(":", "Command bar (tab completes)")
	key("/", "Filter rows (regex, case-insensitive; prefix ! to invert)")
	key("esc", "Clear filter, or go back")
	key("ctrl-r", "Reload the current view")
	key("?", "This help")
	key("ctrl-c", "Quit (or :q)")
	key("j/k ↑/↓", "Move")
	key("g/G", "Top / bottom")
	key("ctrl-f/b", "Page down / up")

	if len(a.stack) > 0 {
		if acts := a.top().actions(); len(acts) > 0 {
			section("This view")
			for _, act := range acts {
				key(act.label, act.desc)
			}
		}
	}

	section("Secrets view")
	key("enter", "Open folder / describe secret")
	key("x", "Reveal or hide the value (fetched on demand)")
	key("c", "Copy the value to the clipboard")
	key("d", "Describe")
	key("ctrl-e", "Compare the key across all environments")
	key("i", "Secret imports at this path")
	key("E", "Export the visible secrets to .env/.json/.yaml")
	key("-", "Parent folder")
	key("1-9", "Switch environment, same path")

	section("Certificates view")
	key("enter/d", "Describe (subject, SANs, usages, fingerprints, renewal)")
	key("p", "Describe with the certificate PEM and chain")
	key("c", "Copy the certificate PEM + chain")
	key("a", "Applications (enter lists an application's certificates, o its profiles)")
	key("C / o / l", "CAs / profiles / alerts (enter on a CA or profile lists its certificates)")

	section("PAM accounts view")
	key("enter/d", "Describe (launch readiness, health, approval/MFA/reason guards)")
	key("s", "Start a session (runs `infisical pam access`; infi9 resumes when it ends)")
	key("f", "Folders (enter lists a folder's accounts)")
	key("S / h", "All sessions / the selected account's session history")

	section("Commands")
	for _, c := range commands {
		fmt.Fprintf(&b, "  %s%-28s %s%s\n", tag(colMenuKey), tview.Escape(":"+strings.Join(c.names, " :")), tag(colMenuDesc), tview.Escape(c.desc))
	}
	fmt.Fprintf(&b, "\n%sinfi9 is read-only: it never creates, changes or deletes anything in Infisical,\nand never reads certificate private keys or PAM credentials. Starting a PAM\nsession is done by the Infisical CLI, not by infi9.\n", tag(colDim))
	v.tv.SetText(b.String())
	return v
}

func (v *helpView) crumb() string              { return "help" }
func (v *helpView) primitive() tview.Primitive { return v.tv }
func (v *helpView) actions() []action          { return nil }
func (v *helpView) activate()                  {}
func (v *helpView) reload()                    {}
func (v *helpView) setFilter(string)           {}
func (v *helpView) filterText() string         { return "" }
