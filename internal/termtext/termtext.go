// Package termtext makes text from outside infi9 (servers, kubectl, other
// programs) safe to print to a terminal.
package termtext

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// Clean makes s safe to show on one line: line breaks, tabs and other
// whitespace controls become spaces, and any other control, bidirectional or
// zero-width character becomes U+FFFD. Replacing rather than dropping them
// keeps a name with one distinct from a name without.
func Clean(s string) string { return strings.Map(Rune, s) }

// CleanLines is Clean for multi-line text: it keeps newlines.
func CleanLines(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		return Rune(r)
	}, s)
}

// Rune is Clean for a single character.
func Rune(r rune) rune {
	switch {
	case !special(r):
		return r
	case unicode.IsSpace(r):
		return ' '
	}
	return unicode.ReplacementChar
}

// special reports whether r is a control (C0, DEL, C1), line separator,
// bidirectional or zero-width character. The zero-width joiner is not: emoji
// such as 👩‍💻 are built with it.
func special(r rune) bool {
	switch {
	case unicode.IsControl(r), unicode.Is(unicode.Bidi_Control, r):
		return true
	case r == '\u200d':
		return false
	}
	return r == '\u00ad' || r == '\u180e' || r >= '\u200b' && r <= '\u200f' ||
		r == '\u2028' || r == '\u2029' || r >= '\u2060' && r <= '\u206f' || r == '\ufeff'
}

// WriteJSON writes v as JSON, indented by indent. Characters that Clean would
// replace are written as \u escapes, so the values stay complete.
func WriteJSON(w io.Writer, v any, indent string) error {
	var enc, out bytes.Buffer
	e := json.NewEncoder(&enc)
	e.SetIndent("", indent)
	if err := e.Encode(v); err != nil {
		return err
	}
	// The encoder has already escaped C0 characters inside strings, so what is
	// left below U+0020 is its own layout, and the rest can only be in strings.
	for _, r := range enc.String() {
		if r >= ' ' && special(r) {
			fmt.Fprintf(&out, `\u%04x`, r)
		} else {
			out.WriteRune(r)
		}
	}
	_, err := w.Write(out.Bytes())
	return err
}
