// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/Privasys/enclave-vaults-client/go/vault"
)

// "Not here" is said only when every vault says it: one that fails, or one
// that holds the key while another does not, is another matter.
func TestMemberPoliciesNotFoundMeansEveryVault(t *testing.T) {
	absent := &vault.ErrVaultError{Message: "key not found"}
	down := errors.New("dial: timeout")
	for name, c := range map[string]struct {
		answers  []error
		notFound bool
	}{
		"every vault says no": {[]error{absent, absent}, true},
		"one holds it":        {[]error{absent, nil}, false},
		"one is down":         {[]error{absent, down}, false},
		"down first":          {[]error{down, absent}, false},
		"no vault":            {nil, false},
	} {
		eps := []string{"a", "b"}[:len(c.answers)]
		_, err := memberPolicies(eps, func(ep string) (json.RawMessage, uint32, error) {
			if e := c.answers[ep[0]-'a']; e != nil {
				return nil, 0, e
			}
			return json.RawMessage(`{"version":1}`), 1, nil
		})
		if err == nil || errors.Is(err, ErrKeyNotFound) != c.notFound {
			t.Errorf("%s: %v", name, err)
		}
	}
}
