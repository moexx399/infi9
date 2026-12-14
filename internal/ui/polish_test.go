package ui

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
)

func TestGatewaysAndConnections(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("api-gateway")
	cmd(h, "gateways")
	h.waitFor("Gateways(organization)")
	h.waitFor("dc2-gateway")
	h.waitFor("unregistered")
	h.waitFor("6 gateway(s)/relay(s), 2 unreachable")
	h.snapshot("gateways")
	txt := h.text()
	if strings.Index(txt, "dc2-gateway") > strings.Index(txt, "dc1-gateway") {
		t.Fatal("unreachable gateways should sort first")
	}
	cmd(h, "connections")
	h.waitFor("Connections(organization)")
	h.waitFor("gateway dc2-gateway is unreachable")
	h.waitFor("6 connection(s), 4 with problems")
	h.snapshot("connections")
	h.typ("/")
	h.typ("stripe")
	h.key(tcell.KeyEnter)
	h.key(tcell.KeyEnter)
	h.waitFor("Connection(stripe)")
	h.waitFor("restricted key lacks rak_write")
	h.waitFor("Credentials are never read")
}

func TestHistoryPlacesAndCommands(t *testing.T) {
	dir := t.TempDir()
	h := start(t, infisical.NewDemo(), func(o *Options) { o.StateDir = dir; o.Project, o.Env = "api-gateway", "dev" })
	h.waitFor("DATABASE_URL")
	cmd(h, "syncs")
	h.waitFor("Syncs(all projects)")
	cmd(h, "history")
	h.waitFor("History(demo)")
	h.waitFor(":syncs")
	h.waitFor("api-gateway dev:/")
	h.snapshot("history")
	// The most recent is first; go to the secrets place (2nd row).
	h.key(tcell.KeyDown)
	h.key(tcell.KeyEnter)
	h.waitFor("Secrets(dev:/)")
	// Up in the command prompt recalls earlier commands.
	h.typ(":")
	h.key(tcell.KeyUp)
	h.waitFor("> history")
	h.key(tcell.KeyUp)
	h.waitFor("> syncs")
	h.key(tcell.KeyDown)
	h.waitFor("> history")
	h.key(tcell.KeyEscape)
	b, err := os.ReadFile(filepath.Join(dir, "history.json"))
	if err != nil || !strings.Contains(string(b), `"syncs"`) {
		t.Fatalf("history not persisted: %s %v", b, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "history.json")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("history perms %v", fi.Mode().Perm())
	}
}

func TestMouse(t *testing.T) {
	h := start(t, infisical.NewDemo(), nil)
	h.waitFor("billing")
	// Find the screen row of "billing" and double-click it.
	click := func(word string, double bool) {
		t.Helper()
		x, y := h.find(word)
		if y < 0 {
			t.Fatalf("%q not on screen", word)
		}
		for i := 0; i < map[bool]int{true: 2, false: 1}[double]; i++ {
			h.sim.InjectMouse(x, y, tcell.Button1, tcell.ModNone)
			h.sim.InjectMouse(x, y, tcell.ButtonNone, tcell.ModNone)
			time.Sleep(30 * time.Millisecond)
		}
	}
	click("billing", true)
	h.waitFor("Environments(billing)")
	click("staging", true)
	h.waitFor("Secrets(staging:/)")
	// Clicking the first breadcrumb goes back to projects.
	click("<projects>", false)
	h.waitGone("<environments>")
	h.waitFor("<t> Tags")
}

func TestMouseDisabled(t *testing.T) {
	h := start(t, infisical.NewDemo(), func(o *Options) { o.NoMouse = true })
	h.waitFor("billing")
	x, y := h.find("billing")
	for i := 0; i < 2; i++ {
		h.sim.InjectMouse(x, y, tcell.Button1, tcell.ModNone)
		h.sim.InjectMouse(x, y, tcell.ButtonNone, tcell.ModNone)
	}
	time.Sleep(300 * time.Millisecond)
	if strings.Contains(h.text(), "Environments(billing)") {
		t.Fatal("mouse handled although disabled")
	}
}

func TestMetadataCache(t *testing.T) {
	fake := infisical.NewDemo()
	// Not t.TempDir: the ctrl-r refetch below saves the cache from a
	// background goroutine that may still be writing its .tmp file when the
	// test ends, and t.TempDir fails on a directory that is not empty.
	dir, err := os.MkdirTemp("", "infi9-cache-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		time.Sleep(100 * time.Millisecond)
		_ = os.RemoveAll(dir)
	})
	h := start(t, fake, func(o *Options) { o.CacheDir = dir })
	h.waitFor("api-gateway")
	cmd(h, "find REDIS")
	h.waitFor("match(es) in")
	first := fake.CallCount("ListSecretsRecursive")
	if first == 0 {
		t.Fatal("no recursive listing")
	}
	h.key(tcell.KeyEscape)
	cmd(h, "find JWT")
	h.waitFor("Find(JWT)")
	h.waitFor("cached")
	if n := fake.CallCount("ListSecretsRecursive"); n != first {
		t.Fatalf("second find hit the API: %d calls, want %d", n, first)
	}
	// ctrl-r bypasses the cache.
	h.key(tcell.KeyCtrlR)
	h.waitFor("match(es) in")
	deadline := time.Now().Add(3 * time.Second)
	for fake.CallCount("ListSecretsRecursive") < 2*first && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := fake.CallCount("ListSecretsRecursive"); n < 2*first {
		t.Fatalf("ctrl-r did not refetch: %d calls", n)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "meta-*.json"))
	if len(files) != 1 {
		t.Fatalf("cache files = %v", files)
	}
	b, _ := os.ReadFile(files[0])
	if strings.Contains(string(b), "postgres://") || regexp.MustCompile(`"secretValue":"[^"]`).Match(b) {
		t.Fatal("cache contains secret values")
	}
	if fi, _ := os.Stat(files[0]); fi.Mode().Perm() != 0o600 {
		t.Fatalf("cache perms %v", fi.Mode().Perm())
	}
}
