// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func pendingList(t *testing.T, s string) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestOnlyPending(t *testing.T) {
	// The same build staged on every vault is one id.
	id, err := onlyPending(pendingList(t, `{"vaults":[{"pending":[{"id":1}]},{"pending":[{"id":1}]},{"pending":[]}]}`))
	if err != nil || id != 1 {
		t.Fatalf("id %d, err %v", id, err)
	}
	// Id 0 is a real id, not "unset".
	if id, err := onlyPending(pendingList(t, `{"vaults":[{"pending":[{"id":0}]}]}`)); err != nil || id != 0 {
		t.Fatalf("id %d, err %v", id, err)
	}
	if _, err := onlyPending(pendingList(t, `{"vaults":[{"pending":[{"id":2},{"id":1}]}]}`)); err == nil || !strings.Contains(err.Error(), "several builds are staged (#1, #2)") {
		t.Fatalf("err %v", err)
	}
	if _, err := onlyPending(pendingList(t, `{"vaults":[{"pending":[]}]}`)); err == nil || !strings.Contains(err.Error(), "nothing is staged") {
		t.Fatalf("err %v", err)
	}
}

// The id the stage answered with wins, without asking the platform again.
func TestPendingForTakesTheStagedID(t *testing.T) {
	id, err := pendingFor(context.Background(), nil, "app", "v", map[string]interface{}{"pending_id": float64(1)})
	if err != nil || id != 1 {
		t.Fatalf("id %d, err %v", id, err)
	}
}
