// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package output renders command results as a human table or as machine JSON
// or YAML, selected by the --format flag. Agents pass --format json for a
// stable, parseable surface.
package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Table is a set of column headers and rows.
type Table struct {
	Headers []string
	Rows    [][]string
}

// Emit writes v in the requested format. For "table" it calls tableFn to build
// the columns; for "json"/"yaml" it marshals v directly. tableFn may be nil
// when only structured output makes sense.
func Emit(format string, v interface{}, tableFn func() Table) error {
	if format != "json" && format != "yaml" && tableFn != nil {
		return writeTable(os.Stdout, tableFn())
	}
	return Write(os.Stdout, format, v)
}

// Write writes v to w as YAML when format is "yaml", else as JSON.
func Write(w io.Writer, format string, v interface{}) error {
	if format == "yaml" {
		return writeYAML(w, v)
	}
	return writeJSON(w, v)
}

// writeJSON writes v. Go's encoder escapes C0 controls only: the other hidden
// characters (DEL, C1, bidirectional overrides, zero-width) are escaped here,
// so JSON on a terminal cannot act on it. They can only be inside strings, and
// any parser reads the same value back.
func writeJSON(w io.Writer, v interface{}) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	_, err := io.WriteString(w, Visible(strings.ToValidUTF8(buf.String(), "�")))
	return err
}

// writeYAML writes v, with the same escapes as writeJSON. YAML has them in
// double-quoted scalars only, so a value that needs one is quoted first.
func writeYAML(w io.Writer, v interface{}) error {
	b, err := encodeYAML(v)
	if err != nil {
		return err
	}
	if Visible(string(b)) != string(b) {
		var n yaml.Node
		if err := n.Encode(v); err != nil {
			return err
		}
		quoteHidden(&n)
		if b, err = encodeYAML(&n); err != nil {
			return err
		}
		b = []byte(yamlEscapes(string(b)))
	}
	_, err = w.Write(b)
	return err
}

func encodeYAML(v interface{}) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	err := enc.Close()
	return buf.Bytes(), err
}

func quoteHidden(n *yaml.Node) {
	if n.Kind == yaml.ScalarNode && Visible(n.Value) != n.Value {
		n.Style = yaml.DoubleQuotedStyle
	}
	for _, c := range n.Content {
		quoteHidden(c)
	}
}

// yamlEscapes writes the hidden characters of a YAML document as escapes. YAML
// has no surrogate pairs: above U+FFFF the escape is \UXXXXXXXX.
func yamlEscapes(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t' || !hidden(r):
			b.WriteRune(r)
		case r > 0xffff:
			fmt.Fprintf(&b, "\\U%08x", r)
		default:
			b.WriteString(escapeRune(r))
		}
	}
	return b.String()
}

// gap separates two columns.
const gap = "   "

// writeTable writes the columns. Cells may hold text other people wrote, so
// every one is cleaned; colour is added after the widths are known.
func writeTable(w io.Writer, t Table) error {
	if len(t.Rows) == 0 {
		fmt.Fprintln(w, "No items.")
		return nil
	}
	all := make([][]string, 0, len(t.Rows)+1)
	if len(t.Headers) > 0 {
		all = append(all, t.Headers)
	}
	all = append(all, t.Rows...)
	var widths []int
	for i, row := range all {
		clean := make([]string, len(row))
		for j, c := range row {
			clean[j] = Cell(c)
			if j == len(widths) {
				widths = append(widths, 0)
			}
			widths[j] = max(widths[j], utf8.RuneCountInString(clean[j]))
		}
		all[i] = clean
	}
	for i, row := range all {
		header := i == 0 && len(t.Headers) > 0
		// Nothing after the last cell that has text.
		last := len(row) - 1
		for last > 0 && row[last] == "" {
			last--
		}
		var b strings.Builder
		for j := 0; j <= last && j < len(row); j++ {
			if j > 0 {
				b.WriteString(gap)
			}
			b.WriteString(paintCell(t.Headers, row, j, header))
			if j < last {
				b.WriteString(strings.Repeat(" ", widths[j]-utf8.RuneCountInString(row[j])))
			}
		}
		if _, err := fmt.Fprintln(w, b.String()); err != nil {
			return err
		}
	}
	return nil
}

// paintCell colours headers, and the cells that hold a status: a STATUS or
// STATE column, or such a field in a FIELD/VALUE table.
func paintCell(headers, row []string, j int, header bool) string {
	if header {
		return Slate(row[j])
	}
	label := ""
	switch {
	case j < len(headers) && headers[j] == "VALUE" && j > 0:
		label = row[0]
	case j < len(headers):
		label = headers[j]
	}
	switch strings.ToLower(label) {
	case "status", "state", "quote status", "verified":
		return Status(row[j])
	}
	return row[j]
}

// Str returns a string field from a generic record, or "" if absent.
func Str(m map[string]interface{}, key string) string {
	if v, ok := m[key]; ok && v != nil {
		switch t := v.(type) {
		case string:
			return t
		default:
			return fmt.Sprintf("%v", t)
		}
	}
	return ""
}
