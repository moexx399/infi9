package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestXrayCommand(t *testing.T) {
	var out bytes.Buffer
	// -namespace=, as typed with a single dash; billing has critical problems.
	code, err := runXray([]string{"-namespace=billing", "--demo"}, &out)
	if err != nil || code != 2 {
		t.Fatalf("code=%d err=%v\n%s", code, err, out.String())
	}
	txt := out.String()
	for _, want := range []string{"xray prod-eks / billing", "│ StaticSecret", "──▶", "billing/billing-env", "Problems (3)",
		"critical Deployment billing/billing-api: can't start: Secret billing-env not found"} {
		if !strings.Contains(txt, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if strings.Contains(txt, "\x1b[") {
		t.Error("colors when not a terminal")
	}
	t.Log("\n" + txt)

	// Positional namespace after flags, colors forced, warnings only -> 1.
	out.Reset()
	code, err = runXray([]string{"--demo", "--color=always", "api"}, &out)
	if err != nil || code != 1 || !strings.Contains(out.String(), "\x1b[33m") || !strings.Contains(out.String(), "won't restart") {
		t.Fatalf("api: code=%d err=%v", code, err)
	}
	// --exit-zero, tree.
	out.Reset()
	code, _ = runXray([]string{"-n", "api", "--demo", "--format", "tree", "--exit-zero"}, &out)
	if code != 0 || !strings.Contains(out.String(), "└── ") || !strings.Contains(out.String(), "Connection infisical-system/infisical") {
		t.Fatalf("tree: %d\n%s", code, out.String())
	}
	// JSON.
	out.Reset()
	runXray([]string{"-n", "billing", "--demo", "--format", "json"}, &out)
	var j struct {
		Context  string
		Nodes    []struct{ Key, Health string }
		Edges    []struct{ From, To string }
		Problems []struct{ Severity, Node, Text string }
	}
	if err := json.Unmarshal(out.Bytes(), &j); err != nil || j.Context != "prod-eks" || len(j.Nodes) == 0 || len(j.Edges) == 0 || len(j.Problems) != 3 || j.Problems[0].Severity != "critical" {
		t.Fatalf("json: %v %+v", err, j)
	}
	// Mermaid, SVG.
	for format, prefix := range map[string]string{"mermaid": "flowchart LR", "svg": "<svg "} {
		out.Reset()
		runXray([]string{"-n", "api", "--demo", "--format", format}, &out)
		if !strings.HasPrefix(out.String(), prefix) {
			t.Fatalf("%s: %.40s", format, out.String())
		}
	}
	// No namespace: list them.
	out.Reset()
	code, err = runXray([]string{"--demo"}, &out)
	if err != nil || code != 0 || !strings.Contains(out.String(), "NAMESPACE") || !strings.Contains(out.String(), "billing") {
		t.Fatalf("list: %d %v\n%s", code, err, out.String())
	}
	// Another demo cluster; an empty namespace.
	out.Reset()
	if code, _ := runXray([]string{"--demo", "--kube-context", "staging-gke", "-n", "nothing-here"}, &out); code != 0 || !strings.Contains(out.String(), "xray staging-gke / nothing-here") || !strings.Contains(out.String(), "Nothing in namespace") {
		t.Fatalf("empty: %d\n%s", code, out.String())
	}
	// Errors.
	for _, args := range [][]string{{"--demo", "a", "b"}, {"--demo", "--format", "png", "-n", "x"}, {"--demo", "--color", "maybe"}, {"--bogus"}} {
		if code, err := runXray(args, &out); code != 3 || err == nil {
			t.Errorf("%v: code=%d err=%v", args, code, err)
		}
	}
}
