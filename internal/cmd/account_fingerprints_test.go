// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package cmd

import (
	"reflect"
	"testing"
)

// People see owners by fingerprint, not account id; without fingerprints the
// table shows ids as before.
func TestOwnersTableShowsFingerprints(t *testing.T) {
	res := map[string]interface{}{"owners": []interface{}{
		map[string]interface{}{"sub": "s1", "name": "Ann", "email": "a@x"},
		map[string]interface{}{"sub": "s2", "name": "Bob", "email": "b@x"},
	}}
	tab := ownersTable(res, map[string]string{"s1": "abcdefgh…stuvwxyz"})
	if !reflect.DeepEqual(tab.Headers, []string{"NAME", "EMAIL", "ADDED", "FINGERPRINT"}) {
		t.Fatalf("headers %v", tab.Headers)
	}
	if tab.Rows[0][3] != "abcdefgh…stuvwxyz" || tab.Rows[1][3] != "(not on the app's team)" {
		t.Fatalf("rows %v", tab.Rows)
	}
	for _, r := range tab.Rows {
		for _, c := range r {
			if c == "s1" || c == "s2" {
				t.Fatalf("an account id is shown: %v", r)
			}
		}
	}
	old := ownersTable(res, nil)
	if old.Headers[3] != "SUBJECT" || old.Rows[0][3] != "s1" {
		t.Fatalf("without fingerprints: %v %v", old.Headers, old.Rows)
	}
}
