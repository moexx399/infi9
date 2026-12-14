package ui

import (
	"strings"
	"testing"
)

func TestDotenvQuote(t *testing.T) {
	cases := map[string]string{
		"plain":        "plain",
		"":             "''",
		"has space":    "'has space'",
		"a#b":          "'a#b'",
		"it's":         `"it's"`,
		"$HOME it's":   `"\$HOME it's"`,
		"line1\nline2": `"line1\nline2"`,
		`back\slash`:   `'back\slash'`,
		"k=v":          "'k=v'",
	}
	for in, want := range cases {
		if got := dotenvQuote(in); got != want {
			t.Errorf("dotenvQuote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestEncodeExportFormats(t *testing.T) {
	keys := []string{"B", "A"}
	vals := map[string]string{"A": "1", "B": "two words"}
	env, _ := encodeExport("x.env", keys, vals)
	if string(env) != "A=1\nB='two words'\n" {
		t.Errorf("env = %q", env)
	}
	js, _ := encodeExport("x.json", keys, vals)
	if !strings.Contains(string(js), `"A": "1"`) || !strings.Contains(string(js), `"B": "two words"`) {
		t.Errorf("json = %s", js)
	}
	ym, _ := encodeExport("x.YAML", keys, vals)
	if string(ym) != "A: \"1\"\nB: \"two words\"\n" {
		t.Errorf("yaml = %q", ym)
	}
}

func TestDefaultExportName(t *testing.T) {
	if got := defaultExportName("api", "prod", "/backend/oauth"); got != "api_prod_backend-oauth.env" {
		t.Errorf("got %q", got)
	}
	if got := defaultExportName("api", "dev", "/"); got != "api_dev.env" {
		t.Errorf("got %q", got)
	}
}

func TestMatcher(t *testing.T) {
	m := matcher("^db")
	if !m("DB_URL") || m("X_DB") {
		t.Error("regex filter")
	}
	if !matcher("!redis")("DB") || matcher("!redis")("REDIS_URL") {
		t.Error("negated filter")
	}
	if !matcher("a(b")("xa(by") {
		t.Error("invalid regex should fall back to substring")
	}
}
