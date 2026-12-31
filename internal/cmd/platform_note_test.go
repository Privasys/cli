// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"io"
	"os"
	"testing"

	"github.com/Privasys/cli/internal/config"
)

// Away from a terminal the platform is named only when PRIVASYS_ENDPOINT made
// this a run for the test platform.
func TestPlatformNoteOutsideATerminal(t *testing.T) {
	const note = "[test platform, from PRIVASYS_ENDPOINT; --prod for production]\n"
	for _, c := range []struct {
		endpoint, from string
		quiet          bool
		want           string
	}{
		{config.TestEndpoint, endpointVariable, false, note},
		{config.TestEndpoint, endpointVariable, true, ""},
		{config.TestEndpoint, "", false, ""},
		{config.TestEndpoint, "your saved configuration", false, ""},
		{config.DefaultEndpoint, endpointVariable, false, ""},
		{"https://api.example.com", endpointVariable, false, ""},
	} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		saved := os.Stderr
		os.Stderr = w
		platformNote(&Env{Cfg: &config.Configuration{Endpoint: c.endpoint}, PlatformFrom: c.from, Quiet: c.quiet})
		os.Stderr = saved
		w.Close()
		got, _ := io.ReadAll(r)
		if string(got) != c.want {
			t.Errorf("%s from %q, quiet %v: %q, want %q", c.endpoint, c.from, c.quiet, got, c.want)
		}
	}
}
