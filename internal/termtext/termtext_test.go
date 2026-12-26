package termtext

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"a\x00b\x1b[2Jc\x07\x7f": "a\ufffdb\ufffd[2Jc\ufffd\ufffd",
		"a\u009b2J\u0090b":       "a\ufffd2J\ufffdb",
		"a\x9bb":                 "a\ufffdb", // not UTF-8
		"a\nb\tc\rd\u0085e":      "a b c d e",
		"a\u2028b\u2029c":        "a b c",
		"a\u202eb\u2066c\u061cd": "a\ufffdb\ufffdc\ufffdd",
		"a\u200bb\u200cc\ufeffd": "a\ufffdb\ufffdc\ufffdd",
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
	if got := CleanLines("a\r\n\x1bb\n"); got != "a \n\ufffdb\n" {
		t.Errorf("CleanLines = %q", got)
	}
	for _, s := range []string{"", "plain", "Zoë Ångström", "e\u0301", "日本語 テスト", "👩\u200d💻 ❤\ufe0f 🇯🇵 👍🏽", "a\u00a0b — “c” │ ✓"} {
		if got := Clean(s); got != s {
			t.Errorf("Clean(%q) = %q, want it unchanged", s, got)
		}
	}
}

func TestWriteJSON(t *testing.T) {
	in := map[string]string{"k": "a\x1b\u009b\x7f\u202e\u200b\n\"\\ é 日本 👩\u200d💻 <b>"}
	var got, plain bytes.Buffer
	if err := WriteJSON(&got, in, "  "); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsFunc(got.String(), func(r rune) bool { return r != '\n' && special(r) }) {
		t.Errorf("special character in %q", got.String())
	}
	var back map[string]string
	if err := json.Unmarshal(got.Bytes(), &back); err != nil || back["k"] != in["k"] {
		t.Errorf("round trip: %v %q", err, back["k"])
	}
	// Ordinary values are encoded as by encoding/json.
	in = map[string]string{"k": "é 日本 👩\u200d💻 <b> \"q\"\n"}
	got.Reset()
	if err := WriteJSON(&got, in, ""); err != nil {
		t.Fatal(err)
	}
	json.NewEncoder(&plain).Encode(in)
	if got.String() != plain.String() {
		t.Errorf("got %s want %s", got.String(), plain.String())
	}
}
