// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package output

import (
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// hidden reports the characters that act on a terminal, or on how text reads,
// instead of showing: C0 and C1 controls, format characters (bidirectional
// overrides, zero-width), and the Unicode line and paragraph separators.
func hidden(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp, unicode.Cf)
}

// Clean makes text that someone else wrote (an enclave, the attestation
// server, another account) safe to print: every hidden character is dropped
// except newline and tab, and invalid UTF-8 becomes U+FFFD. Everything remote
// that reaches a terminal goes through it, or through Cell or CleanWriter,
// except what a person decides on: that is never altered, see Visible. JSON
// and YAML output escape the same characters (writeJSON, writeYAML).
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && hidden(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "�"))
}

// Cell is Clean for one table cell: it also stays on one line.
func Cell(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		return r
	}, Clean(s))
}

// Visible is for what a person reads before they decide (an approval, a
// promote, a list of routes). Dropping a character there would show something
// other than what they approve, so each hidden one is written out instead
// ("\u202e"), and a byte that is not UTF-8 as "\xNN". Newline and tab stay.
func Visible(s string) string { return visible(s, false) }

// VisibleLine is Visible for one value on a line: newline and tab are written
// out too, so a value cannot add a line of its own to the screen.
func VisibleLine(s string) string { return visible(s, true) }

func visible(s string, line bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, "\\x%02x", s[i])
		case hidden(r) && (line || r != '\n' && r != '\t'):
			b.WriteString(escapeRune(r))
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// escapeRune is the JSON escape of a character: \uXXXX, as a surrogate pair
// above U+FFFF.
func escapeRune(r rune) string {
	if r > 0xffff {
		hi, lo := utf16.EncodeRune(r)
		return fmt.Sprintf("\\u%04x\\u%04x", hi, lo)
	}
	return fmt.Sprintf("\\u%04x", r)
}

// CleanWriter cleans a stream (logs, an app's response) on its way to a
// terminal. Close writes what is left of an incomplete character; it does not
// close w.
type CleanWriter struct {
	w    io.Writer
	tail []byte
}

// ForTerminal returns a writer for remote bytes: w itself when it is a pipe or
// a file, which get the bytes as they are, else a CleanWriter. Call the
// returned function when the stream ends.
func ForTerminal(w io.Writer) (io.Writer, func()) {
	if !IsTTY(w) {
		return w, func() {}
	}
	c := &CleanWriter{w: w}
	return c, func() { _ = c.Close() }
}

// Write cleans p, keeping back a character cut at its end for the next call.
func (c *CleanWriter) Write(p []byte) (int, error) {
	buf := append(c.tail, p...)
	cut := len(buf)
	// An incomplete character is at most the last UTFMax-1 bytes.
	for i := len(buf) - 1; i >= 0 && i >= len(buf)-utf8.UTFMax+1; i-- {
		if utf8.RuneStart(buf[i]) {
			if !utf8.FullRune(buf[i:]) {
				cut = i
			}
			break
		}
	}
	c.tail = append([]byte(nil), buf[cut:]...)
	if _, err := io.WriteString(c.w, Clean(string(buf[:cut]))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close writes the rest of an incomplete character.
func (c *CleanWriter) Close() error {
	if len(c.tail) == 0 {
		return nil
	}
	_, err := io.WriteString(c.w, Clean(string(c.tail)))
	c.tail = nil
	return err
}
