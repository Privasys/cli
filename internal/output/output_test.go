// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package output

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestCleanDropsWhatActsOnATerminal(t *testing.T) {
	for in, want := range map[string]string{
		"plain\ttext\nline":  "plain\ttext\nline",
		"\x1b[31mred\x1b[0m": "[31mred[0m",
		"\x1b]0;title\x07x":  "]0;titlex",
		"over\rwrite\b":      "overwrite",
		"c1 \u009b31m":       "c1 31m",
		"raw c1 \x9b31m":     "raw c1 �31m",
		"bidi ‮gnp.exe":      "bidi gnp.exe",
		"zero​width line":    "zerowidthline",
		"héllo ✓ 日本":         "héllo ✓ 日本",
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Cell("a\nb\tc\x1b[2J"); got != "a b c[2J" {
		t.Errorf("Cell = %q", got)
	}
}

// However a stream is cut, the result is what Clean gives for the whole.
func TestCleanWriterAcrossAnyCut(t *testing.T) {
	const in = "日本\x1b[2Jé\u009b‮✓\xff end\xe6\x97"
	for size := 1; size <= len(in); size++ {
		var out bytes.Buffer
		w := &CleanWriter{w: &out}
		for i := 0; i < len(in); i += size {
			end := min(i+size, len(in))
			if n, err := w.Write([]byte(in[i:end])); err != nil || n != end-i {
				t.Fatalf("write: %d, %v", n, err)
			}
		}
		_ = w.Close()
		if got := out.String(); strings.ToValidUTF8(got, "") != got || strings.ContainsAny(got, "\x1b\u009b‮") || !strings.HasPrefix(got, "日本[2Jé✓") {
			t.Errorf("cut every %d: %q", size, got)
		}
	}
}

// A pipe or a file gets the bytes as they are.
func TestForTerminalLeavesAPipeAlone(t *testing.T) {
	var out bytes.Buffer
	w, done := ForTerminal(&out)
	_, _ = w.Write([]byte("\x1b[31m\xff"))
	done()
	if out.String() != "\x1b[31m\xff" {
		t.Errorf("got %q", out.String())
	}
}

func TestAgo(t *testing.T) {
	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return base }
	defer func() { now = time.Now }()
	for d, want := range map[time.Duration]string{
		10 * time.Second: "just now", time.Minute: "1 minute ago", 90 * time.Minute: "1 hour ago",
		47 * time.Hour: "47 hours ago", 49 * time.Hour: "2 days ago", 100 * 24 * time.Hour: "3 months ago",
		800 * 24 * time.Hour: "2 years ago", -3 * time.Hour: "in 3 hours",
	} {
		if got := Ago(base.Add(-d).Format(time.RFC3339Nano)); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
	if Ago("") != "" || Ago("soon") != "soon" || When("") != "" {
		t.Error("a value that is not a time was changed")
	}
	if got := When("2026-12-02T11:00:00.5Z"); got != "2026-12-02 11:00 UTC (59 minutes ago)" {
		t.Errorf("When = %q", got)
	}
}

func TestNumbersAndMoney(t *testing.T) {
	for v, want := range map[float64]string{0: "0", 62760: "62,760", 2.91556e+06: "2,915,560", 12.5: "12.5", -1234.567: "-1,234.57", 100: "100"} {
		if got := Number(v); got != want {
			t.Errorf("Number(%v) = %q, want %q", v, got, want)
		}
	}
	for v, want := range map[float64]string{0: "£0.00", 8905827725: "£8,905.83", -60000: "-£0.06", -278: "-£0.000278", 43200000: "£43.20", 1: "£0.000001"} {
		if got := Money(v); got != want {
			t.Errorf("Money(%v) = %q, want %q", v, got, want)
		}
	}
}

// Cells are cleaned, columns line up whatever is coloured, and the last column
// has no trailing spaces.
func TestWriteTable(t *testing.T) {
	tbl := Table{Headers: []string{"NAME", "STATE", "ID"}, Rows: [][]string{
		{"a\x1b[2J", "running", "1"}, {"longer-name", "awaiting configuration", ""}}}
	var plain bytes.Buffer
	if err := writeTable(&plain, tbl); err != nil {
		t.Fatal(err)
	}
	want := "NAME          STATE                    ID\n" +
		"a[2J          running                  1\n" +
		"longer-name   awaiting configuration\n"
	if plain.String() != want {
		t.Errorf("got\n%q\nwant\n%q", plain.String(), want)
	}

	useColor = true
	defer func() { useColor = false }()
	var coloured bytes.Buffer
	_ = writeTable(&coloured, tbl)
	s := coloured.String()
	if !strings.Contains(s, cGreen+"running"+cReset) || !strings.Contains(s, cAmber+"awaiting configuration"+cReset) {
		t.Errorf("status not coloured: %q", s)
	}
	for _, c := range []string{cGreen, cAmber, cRed, cSlate, cBold, cReset} {
		s = strings.ReplaceAll(s, c, "")
	}
	if s != want {
		t.Errorf("colour moved the columns:\n%q", s)
	}
}

func TestStatusColour(t *testing.T) {
	useColor = true
	defer func() { useColor = false }()
	for v, code := range map[string]string{"running": cGreen, "active": cGreen, "failed: no space": cRed, "NOT verified": cRed,
		"building": cAmber, "stopped": cSlate, "something new": "", "": ""} {
		want := v
		if code != "" {
			want = code + v + cReset
		}
		if got := Status(v); got != want {
			t.Errorf("Status(%q) = %q", v, got)
		}
	}
}
