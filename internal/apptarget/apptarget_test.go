// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package apptarget

import (
	"context"
	"errors"
	"testing"

	"github.com/Privasys/cli/internal/ratls"
)

// A record of another app than the one asked for is refused before anything
// else is read (the client is never used).
func TestResolveRefusesAnotherAppsRecord(t *testing.T) {
	const asked = "0f8e5a2c-1b3d-4e6f-8a9b-0c1d2e3f4a5b"
	for _, id := range []string{"1f8e5a2c-1b3d-4e6f-8a9b-0c1d2e3f4a5b", ""} {
		_, _, err := Resolve(context.Background(), nil, map[string]interface{}{"id": id}, asked)
		if !errors.Is(err, ratls.ErrRefused) {
			t.Errorf("id %q: %v", id, err)
		}
	}
}
