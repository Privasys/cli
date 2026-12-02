// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package output

import (
	"io"
	"strings"
	"unicode"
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
// that reaches a terminal goes through it, or through Cell or CleanWriter;
// JSON output needs none of them, its encoder escapes controls.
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
