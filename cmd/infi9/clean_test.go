package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/moexx399/infi9/internal/infisical"
	"github.com/moexx399/infi9/internal/kube"
)

// odd has C0, C1, DEL, bidirectional and zero-width characters and a line of
// its own, then text that must stay as it is.
const odd = "\x1b]0;t\x07\x1b[2J\u009b31m\x7f\u202e\u200b\r\nFORGED é日本👩\u200d💻"

var ownColor = regexp.MustCompile("\x1b\\[[0-9]+m")

func checkPlain(t *testing.T, name, out string) {
	t.Helper()
	if i := strings.IndexFunc(out, func(r rune) bool {
		return unicode.IsControl(r) && r != '\n' || unicode.Is(unicode.Bidi_Control, r) || r == '\u200b'
	}); i >= 0 {
		t.Errorf("%s: special character in output: %q", name, out[max(0, i-30):min(len(out), i+30)])
	}
}

// checkText is checkPlain for tables and drawings, where outside text must
// not start a line either.
func checkText(t *testing.T, name, out string) {
	t.Helper()
	checkPlain(t, name, out)
	if strings.Contains(out, "\nFORGED") {
		t.Errorf("%s: outside text started a line:\n%s", name, out)
	}
	if !strings.Contains(out, "é日本👩\u200d💻") {
		t.Errorf("%s: ordinary text changed:\n%s", name, out)
	}
}

func TestReportCleansServerText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body any
		switch r.URL.Path {
		case "/api/v1/projects":
			body = map[string]any{"projects": []any{
				map[string]any{"id": "p1", "name": "project" + odd, "slug": "p", "type": "secret-manager"},
				map[string]any{"id": "p2", "name": "denied" + odd, "slug": "d", "type": "secret-manager"},
			}}
		case "/api/v1/secret-syncs":
			if r.URL.Query().Get("projectId") == "p1" {
				body = map[string]any{"secretSyncs": []any{map[string]any{"id": "s1", "name": "sync" + odd,
					"destination": "dest" + odd, "syncStatus": "failed", "lastSyncMessage": "msg" + odd}}}
			}
		}
		if body == nil {
			w.WriteHeader(http.StatusForbidden)
			body = map[string]any{"statusCode": 403, "error": "Forbidden", "message": "no" + odd}
		}
		json.NewEncoder(w).Encode(body)
	}))
	defer srv.Close()
	t.Setenv("INFI9_CONFIG", filepath.Join(t.TempDir(), "none.yaml"))
	t.Setenv("INFISICAL_DOMAIN", srv.URL)
	t.Setenv("INFISICAL_TOKEN", "test-token")

	var out bytes.Buffer
	if code, err := runReport([]string{"--verbose"}, &out); err != nil || code < 2 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	checkText(t, "text", out.String())
	for _, want := range []string{"sync", "project", "dest", "not readable: denied"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("text lacks %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	if _, err := runReport([]string{"syncs", "--format", "json"}, &out); err != nil {
		t.Fatal(err)
	}
	checkPlain(t, "json", out.String())
	var r struct {
		Items []struct{ Name, Where, Detail string }
	}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || len(r.Items) != 1 {
		t.Fatalf("json: %v\n%s", err, out.String())
	}
	if it := r.Items[0]; it.Name != "sync"+odd || it.Where != "project"+odd || it.Detail != "dest"+odd+": msg"+odd {
		t.Errorf("json values changed: %+q", it)
	}
}

// fakeKubectl writes a kubectl that serves the demo cluster with odd after
// every "billing" and in every condition message, and returns its namespace.
func fakeKubectl(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script")
	}
	dir := t.TempDir()
	quoted, _ := json.Marshal(odd)
	esc := string(quoted[1 : len(quoted)-1])
	save := func(resource string, data []byte, err error) {
		if err != nil {
			return // the script reports it as not installed
		}
		s := strings.ReplaceAll(string(data), "billing", "billing"+esc)
		s = regexp.MustCompile(`"message": ?"`).ReplaceAllLiteralString(s, `"message":"m`+esc)
		if err := os.WriteFile(filepath.Join(dir, resource), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	demo := kube.NewDemo(time.Now())
	for _, k := range kube.Kinds {
		data, err := demo.List(context.Background(), k)
		save(k.Plural, data, err)
	}
	for _, res := range []string{"pods", "deployments", "statefulsets", "daemonsets", "ingresses", "events"} {
		data, err := demo.GetJSON(context.Background(), res, "billing", "")
		save(res, data, err)
	}
	script := "#!/bin/sh\nwhile [ \"$1\" != get ]; do shift; done\nf=\"" + dir + "/${2%%.*}\"\n" +
		"[ -f \"$f\" ] || { echo \"error: the server doesn't have a resource type\" >&2; exit 1; }\ncat \"$f\"\n"
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(conf, []byte("kubernetes:\n  kubectl: "+dir+"/kubectl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INFI9_CONFIG", conf)
	return "billing" + odd
}

func TestXrayCleansClusterText(t *testing.T) {
	ns := fakeKubectl(t)
	var out bytes.Buffer
	for _, args := range [][]string{{"--format", "flow"}, {"--format", "tree"}, {"--format", "tree", "--color", "always"}, {"--format", "flow", "--color", "always"}} {
		out.Reset()
		if code, err := runXray(append(args, "-n", ns), &out); err != nil || code != 2 {
			t.Fatalf("%v: code=%d err=%v", args, code, err)
		}
		if colored := strings.Contains(out.String(), ansiRed); colored != (len(args) == 4) {
			t.Errorf("%v: colors = %v", args, colored)
		}
		checkText(t, fmt.Sprint(args), ownColor.ReplaceAllString(out.String(), ""))
	}
	for _, format := range []string{"mermaid", "svg"} {
		out.Reset()
		if _, err := runXray([]string{"--format", format, "-n", ns}, &out); err != nil {
			t.Fatal(err)
		}
		checkPlain(t, format, out.String())
	}
	out.Reset()
	if _, err := runXray(nil, &out); err != nil {
		t.Fatal(err)
	}
	checkText(t, "namespaces", out.String())

	for _, args := range [][]string{{"--format", "json"}, {"--format", "json", "-n", ns}} {
		out.Reset()
		if _, err := runXray(args, &out); err != nil {
			t.Fatal(err)
		}
		checkPlain(t, fmt.Sprint(args), out.String())
		var j struct {
			Namespaces []struct{ Name string }
			Nodes      []struct{ Namespace string }
		}
		if err := json.Unmarshal(out.Bytes(), &j); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, n := range j.Namespaces {
			found = found || n.Name == ns
		}
		for _, n := range j.Nodes {
			found = found || n.Namespace == ns
		}
		if !found {
			t.Errorf("%v: namespace changed or missing:\n%s", args, out.String())
		}
	}
}

func TestPrintErr(t *testing.T) {
	var out bytes.Buffer
	printErr(&out, fmt.Errorf("login failed: %w", &infisical.APIError{Method: "GET", Path: "/x", Status: 403, Message: "no" + odd}))
	checkText(t, "API error", out.String())
	out.Reset()
	printErr(&out, errors.New("line one\nline two\x1b[2J"))
	if got := out.String(); got != "infi9: line one\nline two\ufffd[2J\n" {
		t.Errorf("got %q", got)
	}
}
