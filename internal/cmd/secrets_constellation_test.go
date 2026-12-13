package cmd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Privasys/cli/internal/api"
)

// Without the vault directory there is no built-in vault build to fall back
// on: a secrets op needs the directory or the --vault and --mrenclave flags.
func TestResolveConstellationHasNoBuiltInVault(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	client := api.New(srv.URL, "tok")
	ctx := context.Background()

	_, _, _, err := resolveConstellation(ctx, client, nil, "", "")
	if err == nil || !strings.Contains(err.Error(), "--mrenclave") {
		t.Fatalf("directory down, no flags: got %v", err)
	}
	// Endpoints alone are not enough: the build must come from somewhere.
	if _, _, _, err := resolveConstellation(ctx, client, []string{"10.0.0.1:8619"}, "", ""); err == nil {
		t.Fatal("endpoints without an MRENCLAVE resolved")
	}

	// The flags alone resolve, with Privasys's attestation server, and the
	// directory is not needed.
	before := atomic.LoadInt32(&hits)
	eps, mre, as, err := resolveConstellation(ctx, client, []string{"10.0.0.1:8619"}, "ab", "https://as.example")
	if err != nil || len(eps) != 1 || mre != "ab" || as != "https://as.example" {
		t.Fatalf("flags: %v %v %q %q", err, eps, mre, as)
	}
	if atomic.LoadInt32(&hits) != before {
		t.Fatal("the directory was asked although the flags named everything")
	}
}
