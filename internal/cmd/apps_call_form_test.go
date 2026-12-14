// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileFieldOf(t *testing.T) {
	cases := map[string][2]string{
		"audio.wav":            {"", "audio.wav"},
		"file=audio.wav":       {"file", "audio.wav"},
		`C:\clips\a.wav`:       {"", `C:\clips\a.wav`},
		"./a=b.wav":            {"", "./a=b.wav"},
		"dir/x=y.wav":          {"", "dir/x=y.wav"},
		"=a.wav":               {"", "=a.wav"},
		"voice=C:/clips/a.wav": {"voice", "C:/clips/a.wav"},
	}
	for in, want := range cases {
		f, p := fileFieldOf(in)
		if f != want[0] || p != want[1] {
			t.Errorf("%q: got %q %q, want %q %q", in, f, p, want[0], want[1])
		}
	}
}

func TestBuildFormBody(t *testing.T) {
	dir := t.TempDir()
	wav := filepath.Join(dir, "a.wav")
	if err := os.WriteFile(wav, []byte("audio"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The declared file field is the default; "file" when none is declared.
	for _, c := range []struct {
		declared []string
		want     string
	}{{nil, `name="file"`}, {[]string{"audio"}, `name="audio"`}} {
		body, ct, err := buildFormBody([]string{"model=whisper", "prompt=a=b"}, []string{wav}, c.declared)
		if err != nil || !strings.HasPrefix(ct, "multipart/form-data; boundary=") || !strings.Contains(string(body), c.want) || !strings.Contains(string(body), "a=b") {
			t.Errorf("declared %v: %v %q", c.declared, err, body)
		}
	}
	refused := []struct {
		fields, files, declared []string
	}{
		{[]string{"novalue"}, nil, nil},
		{[]string{"=v"}, nil, nil},
		{nil, []string{wav}, []string{"a", "b"}},
		{nil, []string{filepath.Join(dir, "missing.wav")}, nil},
		{nil, []string{dir}, nil},
	}
	for _, c := range refused {
		if _, _, err := buildFormBody(c.fields, c.files, c.declared); err == nil {
			t.Errorf("accepted %v %v %v", c.fields, c.files, c.declared)
		}
	}
	// Several declared fields: each --file names its own.
	if _, _, err := buildFormBody(nil, []string{"a=" + wav}, []string{"a", "b"}); err != nil {
		t.Errorf("named field: %v", err)
	}
}
