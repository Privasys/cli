// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeNet answers every host itself and records what each one was sent.
type fakeNet struct {
	mu       sync.Mutex
	location string
	status   int
	sent     map[string]string // scheme://host -> Authorization + body
}

func (f *fakeNet) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body := ""
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
	}
	f.sent[r.URL.Scheme+"://"+r.URL.Host+r.URL.Path] = r.Header.Get("Authorization") + " " + body
	w := httptest.NewRecorder()
	if r.URL.Path == "/start" {
		w.Header().Set("Location", f.location)
		w.WriteHeader(f.status)
	} else {
		_, _ = w.WriteString(`{"ok":true}`)
	}
	res := w.Result()
	res.Request = r
	return res, nil
}

// A redirect off the platform's server gets neither the token nor the body.
func TestAPlatformRequestStaysOnItsServer(t *testing.T) {
	const platform = "https://api.example.com"
	post := func(location string, status int) (*fakeNet, error) {
		f := &fakeNet{location: location, status: status, sent: map[string]string{}}
		c := New(platform, "secret-token")
		c.HTTP.Transport = f
		var out map[string]interface{}
		return f, c.do(context.Background(), http.MethodPost, "/start", map[string]string{"password": "registry-secret"}, &out)
	}
	for _, location := range []string{"https://evil.example/x", "https://sub.api.example.com/x", "http://api.example.com/x", "https://api.example.com:8443/x"} {
		for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
			f, err := post(location, status)
			if err == nil || !strings.Contains(err.Error(), "redirects to another server") || strings.Contains(err.Error(), "secret") {
				t.Errorf("%d to %s: %v", status, location, err)
			}
			if len(f.sent) != 1 || !strings.Contains(f.sent[platform+"/start"], "registry-secret") {
				t.Errorf("%d to %s: sent to %v", status, location, f.sent)
			}
		}
	}
	// On the same server a 307 is followed, with both.
	f, err := post("/moved", http.StatusTemporaryRedirect)
	if got := f.sent[platform+"/moved"]; err != nil || !strings.Contains(got, "Bearer secret-token") || !strings.Contains(got, "registry-secret") {
		t.Errorf("same server: %q, %v", got, err)
	}
	if New(platform, "t").HTTP.Timeout == 0 {
		t.Error("platform requests have no time limit")
	}
}
