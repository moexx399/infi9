package ui

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
)

// TestRunInTerminalMessage starts a PAM session and a plugin for real, with a
// script as the command. The message on the terminal must be clean, and the
// script must get the original arguments.
func TestRunInTerminalMessage(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script")
	}
	const odd = "\x1b]0;t\x07\u009b31m\x7f\u202e\u200b\r\nFORGED"
	const oddShown = "\ufffd]0;t\ufffd\ufffd31m\ufffd\ufffd\ufffd  FORGED"
	for _, tc := range []struct{ name, suffix, shown string }{
		{"plain", "", ""},
		{"accented", "-Zoë-Ångström", "-Zoë-Ångström"},
		{"japanese", "-日本語", "-日本語"},
		{"emoji", "-👩\u200d💻🇯🇵👍🏽", "-👩\u200d💻🇯🇵👍🏽"},
		{"special", odd, oddShown},
	} {
		account, accountShown := "/ops/db"+tc.suffix, "/ops/db"+tc.shown
		if strings.Contains(accountShown, " ") {
			accountShown = "'" + accountShown + "'"
		}
		const domain = "https://demo.infisical.local/api"

		t.Run("pam/"+tc.name, func(t *testing.T) {
			r := newTerminalRun(t, "cli"+tc.suffix)
			h := r.start(tc.suffix, nil)
			h.typ("s")
			h.waitFor("Start session")
			for range 4 { // duration, reason, target, port
				h.key(tcell.KeyTab)
			}
			h.key(tcell.KeyEnter)
			h.waitFor("session for db")
			r.check(filepath.Join(r.dir, "cli"+tc.shown)+" pam access "+accountShown+" --duration 1h --domain "+domain,
				"pam", "access", account, "--duration", "1h", "--domain", domain)
		})
		t.Run("plugin/"+tc.name, func(t *testing.T) {
			r := newTerminalRun(t, "cli"+tc.suffix)
			h := r.start(tc.suffix, []Plugin{{Name: "Show", Key: "ctrl-o", Scopes: []string{"pam-accounts"},
				Command: r.bin, Args: []string{"show", "$INFI9_ACCOUNT"}}})
			h.key(tcell.KeyCtrlO)
			h.waitFor("Show finished")
			r.check(filepath.Join(r.dir, "cli"+tc.shown)+" show "+accountShown, "show", account)
		})
	}
}

// terminalRun has a script that records its arguments, and files in place of
// the terminal.
type terminalRun struct {
	t             *testing.T
	dir, bin, out string
}

func newTerminalRun(t *testing.T, name string) *terminalRun {
	t.Helper()
	dir := t.TempDir()
	r := &terminalRun{t: t, dir: dir, bin: filepath.Join(dir, name), out: filepath.Join(dir, "out")}
	script := "#!/bin/sh\nprintf '%s\\0' \"$@\" > '" + dir + "/args'\n"
	if err := os.WriteFile(r.bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(dir, "in")
	if err := os.WriteFile(in, []byte("\n"), 0o600); err != nil { // Enter returns to infi9
		t.Fatal(err)
	}
	stdin, err := os.Open(in)
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := os.Create(r.out)
	if err != nil {
		t.Fatal(err)
	}
	oldIn, oldOut := os.Stdin, os.Stdout
	os.Stdin, os.Stdout = stdin, stdout
	// Runs after the app has stopped: start registers its cleanup later.
	t.Cleanup(func() {
		os.Stdin, os.Stdout = oldIn, oldOut
		stdin.Close()
		stdout.Close()
	})
	return r
}

// start opens the PAM accounts view with one account, /ops/db<suffix>.
func (r *terminalRun) start(suffix string, plugins []Plugin) *harness {
	r.t.Helper()
	fake := infisical.NewDemo()
	acc := fake.PAM.Accounts[0]
	acc.Name, acc.FolderName, acc.IsAccessible, acc.RequireReason = "db"+suffix, "ops", true, false
	fake.PAM.Accounts = []infisical.PamAccount{acc}
	h := start(r.t, fake, func(o *Options) {
		o.Project = "Privileged Access"
		o.Contexts[0].Auth.CLIPath = r.bin
		o.Plugins = plugins
	})
	h.waitFor("Accounts(all folders)[1]")
	return h
}

func (r *terminalRun) check(command string, args ...string) {
	r.t.Helper()
	out, err := os.ReadFile(r.out)
	if err != nil {
		r.t.Fatal(err)
	}
	want := "\n[infi9] running: " + command + "\n[infi9] Ctrl-C ends the session; infi9 resumes afterwards.\n\n" +
		"\n[infi9] press Enter to return to infi9…"
	if string(out) != want {
		r.t.Errorf("terminal got %+q\nwant %+q", out, want)
	}
	data, err := os.ReadFile(filepath.Join(r.dir, "args"))
	if err != nil {
		r.t.Fatal(err)
	}
	if got := strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00"); !slices.Equal(got, args) {
		r.t.Errorf("command ran with %+q\nwant %+q", got, args)
	}
}
