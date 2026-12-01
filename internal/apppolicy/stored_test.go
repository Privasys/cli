package apppolicy

// The digest of the stored policy must be over the bytes the platform holds,
// which are the bytes the enclave digests. A document whose keys are not in
// sorted order (the case for every signed policy with allowed callers) was
// reported as different when the CLI re-encoded it.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Privasys/cli/internal/api"
)

func TestStoredDigestsTheDocumentAsHeld(t *testing.T) {
	doc := `{"seq":4,"app_id":"ab","domains":["app.example.com"],"v":1}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"seq":4,"document":` + doc + `,"last_delivery":"ok"}`))
	}))
	defer srv.Close()

	seq, digest := Stored(context.Background(), api.New(srv.URL, "t"), "ab")
	sum := sha256.Sum256([]byte(doc))
	if seq != 4 || digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("got seq %d digest %s, want 4 and the digest of the bytes as held", seq, digest)
	}
}
