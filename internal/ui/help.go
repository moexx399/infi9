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
	key("A", "Access requests waiting for your approval")
	key("s", "Start a session (runs `infisical pam access`; infi9 resumes when it ends)")
	key("f", "Folders (enter lists a folder's accounts)")
	key("S / h", "All sessions / the selected account's session history")

	key("D / y", "Diff this folder across environments / dynamic secrets here")

	section("Operations")
	key(":find RE", "Find keys in every project and environment (no values read)")
	key(":diff", "Folder diff across environments; v compares values (hashed, then discarded)")
	key(":expiry", "Certificates, CAs, client secrets and PAM grants expiring (w cycles 7/30/90/365d)")
	key(":syncs :rot", "Secret/certificate sync health and secret rotations, failures first")
	key(":audit", "Audit log, last 7 days (p toggles project/org, n loads more)")
	key(":access", "Users, groups and identities in the project (m on a project); r roles")
	key(":identities", "Machine identities; enter shows universal-auth client secrets")
	key(":pulse", "One-screen health overview")
	key(":cr / R", "Secret change requests: enter shows the diff (values hidden; v shows them), a approves, r rejects. Never merges")
	key(":k8s / K", "Kubernetes resources using Infisical: operator CRDs, External Secrets stores/ExternalSecrets/PushSecrets, cert-manager issuers/certificates; f filters by kind, t opens the namespace flowchart, enter describes with recent events, K in secrets shows who uses this folder; o opens the source")
	key(":xray NS", "A namespace's Infisical flows as a flowchart: connection → auth → StaticSecret → Secret → ExternalSecret template → Secret → pods; arrows walk it; problems listed below (p walks them); m copies Mermaid, e writes SVG, v tree")
	key(":kctx [NAME]", "Kubernetes clusters (kubeconfig contexts) and their health; enter switches :k8s and :xray")
	key(":gateways", "Gateways and relays: unreachable or never registered")
	key(":connections", "App connections: failed credential rotation, dead gateway, failing syncs/rotations using them")
	key(":history", "Recent places and commands; ↑/↓ in the command bar recalls commands")
	key("mouse", "Click selects, double-click opens, wheel scrolls, click a breadcrumb to go back (--no-mouse disables)")

	section("PAM approvals")
	key("A / :approvals", "Requests waiting for you; a approves, r rejects (asks for a comment)")
	key("", "Reviews (here and in :cr) are infi9's only writes. --readonly or readOnly: true disables them.")

	if len(a.plugins) > 0 || len(a.hotkeys) > 0 {
		section("Your hotkeys and plugins")
		for _, hk := range a.hotkeys {
			key(hk.spec.label(), ":"+hk.Command+"  "+hk.Description)
		}
		for _, p := range a.plugins {
			key(p.spec.label(), p.Name+" ("+strings.Join(p.Scopes, ",")+")")
		}
	}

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
