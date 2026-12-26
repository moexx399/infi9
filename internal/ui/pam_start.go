package ui

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/config"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/moexx399/infi9/internal/termtext"
	"github.com/rivo/tview"
)

// Starting a PAM session is delegated to the official Infisical CLI
// (`infisical pam access`), like k9s hands the terminal to kubectl for a
// shell. The CLI handles approvals, MFA, device checks, the local proxy and
// session recording; infi9's own API client stays read-only.

// pamAccountPath is the path `infisical pam access` takes: /folder/account.
func pamAccountPath(acc infisical.PamAccount) string {
	if acc.FolderName == "" {
		return "/" + acc.Name
	}
	return "/" + acc.FolderName + "/" + acc.Name
}

type pamStartRequest struct {
	duration, reason, target string
	port                     int
}

func (a *App) pamAccessArgs(acc infisical.PamAccount, r pamStartRequest) []string {
	args := []string{"pam", "access", pamAccountPath(acc), "--duration", r.duration}
	if r.reason != "" {
		args = append(args, "--reason", r.reason)
	}
	if r.target != "" {
		args = append(args, "--target", r.target)
	}
	if r.port > 0 {
		args = append(args, "--port", strconv.Itoa(r.port))
	}
	if a.api != nil {
		args = append(args, "--domain", a.api.Host()+"/api")
	}
	return args
}

func (a *App) cliPath() string {
	if a.ctx.Auth.CLIPath != "" {
		return a.ctx.Auth.CLIPath
	}
	return "infisical"
}

// startPamSession opens the start-session form for an account.
func (a *App) startPamSession(p infisical.Project, acc infisical.PamAccount) {
	if !acc.IsAccessible {
		msg := "this account cannot launch sessions"
		if len(acc.AccessibilityIssues) > 0 {
			msg += ": " + strings.Join(acc.AccessibilityIssues, ", ")
		}
		a.flash(colErr, msg)
		return
	}
	a.push(newPamStartView(a, p, acc))
}

// launchPamSession hands the terminal to `infisical pam access`.
func (a *App) launchPamSession(acc infisical.PamAccount, r pamStartRequest) {
	bin := a.cliPath()
	args := a.pamAccessArgs(acc, r)
	shown := bin + " " + shellJoin(args)
	if a.ctx.Auth.Method == "demo" {
		a.flash(colFlashInfo, "demo mode, not run: "+shown)
		return
	}
	if a.opts.Exec == nil {
		if _, err := exec.LookPath(bin); err != nil {
			a.flash(colErr, fmt.Sprintf("%s not found: install the Infisical CLI (https://infisical.com/docs/cli/overview) and run `infisical login`", bin))
			return
		}
	}
	run := a.opts.Exec
	if run == nil {
		run = a.runInTerminal
	}
	err := run(bin, args)
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		a.flash(colWarn, fmt.Sprintf("session for %s ended (exit %d)", acc.Name, exit.ExitCode()))
	case err != nil:
		a.flash(colErr, "could not start the session: "+err.Error())
	default:
		a.flash(colOK, fmt.Sprintf("session for %s ended", acc.Name))
	}
	if v := a.top(); v != nil {
		if tv, ok := v.(interface{ autoReload() }); ok {
			tv.autoReload()
		}
	}
}

// runInTerminal suspends the TUI and runs a command attached to the
// terminal, then waits for Enter so its last output can be read.
func (a *App) runInTerminal(name string, args []string) error {
	return a.runInTerminalEnv(name, args, nil)
}

// runInTerminalEnv is runInTerminal with an explicit environment (nil
// inherits infi9's).
func (a *App) runInTerminalEnv(name string, args []string, env []string) error {
	// Names from the server can be in the command. Clean a copy for the message;
	// the command itself runs with the original arguments.
	shown := make([]string, len(args))
	for i, s := range args {
		shown[i] = termtext.Clean(s)
	}
	var runErr error
	a.tv.Suspend(func() {
		fmt.Printf("\n[infi9] running: %s %s\n[infi9] Ctrl-C ends the session; infi9 resumes afterwards.\n\n", termtext.Clean(name), shellJoin(shown))
		// Ctrl-C must reach the CLI, not end infi9. Catching (rather than
		// ignoring) SIGINT keeps the child's default handling intact.
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt)
		defer signal.Stop(sig)
		cmd := exec.Command(name, args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.Env = env
		runErr = cmd.Run()
		fmt.Print("\n[infi9] press Enter to return to infi9…")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	})
	return runErr
}

// shellJoin quotes args for display.
func shellJoin(args []string) string {
	out := make([]string, len(args))
	for i, s := range args {
		if s == "" || strings.ContainsAny(s, " \t'\"$`\\") {
			s = "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		}
		out[i] = s
	}
	return strings.Join(out, " ")
}

// ---- start-session form ----

type pamStartView struct {
	a       *App
	root    *tview.Flex
	form    *tview.Form
	acc     infisical.PamAccount
	project infisical.Project
}

func newPamStartView(a *App, p infisical.Project, acc infisical.PamAccount) *pamStartView {
	v := &pamStartView{a: a, acc: acc, project: p, form: tview.NewForm()}

	info := tview.NewTextView().SetDynamicColors(true).SetWrap(true)
	f := newFields()
	f.add("Account", pamAccountPath(acc))
	f.add("Type", dash(acc.AccountType))
	var notes []string
	if acc.RequiresApproval {
		notes = append(notes, "needs approval: the CLI files an access request and waits for it")
	}
	if acc.RequireMFA {
		notes = append(notes, "needs MFA: the CLI prompts for it")
	}
	if acc.RequireDevice {
		notes = append(notes, "needs a device check: the CLI runs it")
	}
	if len(notes) > 0 {
		f.addColored("Guards", strings.Join(notes, "; "), colWarn)
	}
	who := "Runs `infisical pam access` as the user logged in to the Infisical CLI (`infisical login`)"
	if a.ctx.Auth.Method != config.AuthCLI {
		who += ", not this context's " + a.ctx.Auth.Method + " identity"
	}
	f.raw(tag(colDim) + tview.Escape(who+". infi9 suspends while the session runs."))
	info.SetText(f.String())

	reasonLabel := "Reason"
	if acc.RequireReason {
		reasonLabel = "Reason (required)"
	}
	v.form.
		AddInputField("Duration", "1h", 12, nil, nil).
		AddInputField(reasonLabel, "", 60, nil, nil).
		AddInputField("Target host", "", 40, nil, nil).
		AddInputField("Local port", "0", 6, func(text string, last rune) bool { return last >= '0' && last <= '9' }, nil).
		AddButton("Start", v.submit).
		AddButton("Cancel", func() { a.pop() })
	v.form.SetLabelColor(colInfoLabel).
		SetFieldBackgroundColor(tcell.NewRGBColor(38, 38, 38)).SetFieldTextColor(colFg).
		SetButtonBackgroundColor(colBorder).SetButtonTextColor(colCursorFg).
		SetButtonActivatedStyle(tcell.StyleDefault.Background(colCursorBg).Foreground(colCursorFg))
	v.form.SetBackgroundColor(colBg)
	v.form.SetBorderPadding(1, 0, 0, 0)

	v.root = tview.NewFlex().SetDirection(tview.FlexRow).AddItem(info, 6, 0, false).AddItem(v.form, 0, 1, true)
	v.root.SetBorder(true).SetBorderColor(colBorderFocus).SetBorderPadding(0, 0, 1, 1)
	v.root.SetTitle(fmt.Sprintf(" %sStart session%s(%s) ", tag(colTitle), tag(colTitleScope), tview.Escape(acc.Name)))
	return v
}

func (v *pamStartView) crumb() string              { return "start" }
func (v *pamStartView) primitive() tview.Primitive { return v.root }
func (v *pamStartView) actions() []action          { return nil }
func (v *pamStartView) activate()                  { v.a.tv.SetFocus(v.form) }
func (v *pamStartView) reload()                    {}
func (v *pamStartView) setFilter(string)           {}
func (v *pamStartView) filterText() string         { return "" }

// capturesInput tells the app to pass keys through to the form.
func (v *pamStartView) capturesInput() bool { return true }

func (v *pamStartView) text(i int) string {
	return strings.TrimSpace(v.form.GetFormItem(i).(*tview.InputField).GetText())
}

func (v *pamStartView) submit() {
	r := pamStartRequest{duration: v.text(0), reason: v.text(1), target: v.text(2)}
	d, err := time.ParseDuration(r.duration)
	if err != nil || d <= 0 {
		v.a.flash(colErr, "duration must look like 30m, 1h or 2h30m")
		return
	}
	if v.acc.RequireReason && r.reason == "" {
		v.a.flash(colErr, "this account requires a reason")
		return
	}
	if p := v.text(3); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 65535 {
			v.a.flash(colErr, "local port must be 0-65535 (0 picks a free port)")
			return
		}
		r.port = n
	}
	v.a.pop()
	v.a.launchPamSession(v.acc, r)
}
