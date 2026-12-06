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
		_, err := memberPolicies(eps, func(ep string) (json.RawMessage, uint32, vault.KeyType, error) {
			if e := c.answers[ep[0]-'a']; e != nil {
				return nil, 0, "", e
			}
			return json.RawMessage(`{"version":1}`), 1, vault.RawShare, nil
		})
		if err == nil || errors.Is(err, ErrKeyNotFound) != c.notFound {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A whole key (signing, wrapping, MAC) is held by the vault it was created
// on: the others saying it is not there leave them out. A Shamir or threshold
// key missing on one vault is still refused.
func TestMemberPoliciesWholeKeyOnOneVault(t *testing.T) {
	absent := &vault.ErrVaultError{Message: "key not found"}
	for kt, ok := range map[vault.KeyType]bool{
		vault.P256SigningKey: true, vault.Aes256GcmKey: true, vault.HmacSha256Key: true,
		vault.RawShare: false, vault.FrostEd25519: false,
	} {
		got, err := memberPolicies([]string{"a", "b", "c"}, func(ep string) (json.RawMessage, uint32, vault.KeyType, error) {
			if ep != "b" {
				return nil, 0, "", absent
			}
			return json.RawMessage(`{"version":1}`), 1, kt, nil
		})
		if ok && (err != nil || len(got) != 1 || got[0].Endpoint != "b") {
			t.Errorf("%s: %v %v", kt, got, err)
		}
		if !ok && err == nil {
			t.Errorf("%s on one vault of three was accepted", kt)
		}
	}
	// A whole key on two vaults of three: one may be hiding it, refused.
	_, err := memberPolicies([]string{"a", "b", "c"}, func(ep string) (json.RawMessage, uint32, vault.KeyType, error) {
		if ep == "a" {
			return nil, 0, "", absent
		}
		return json.RawMessage(`{"version":1}`), 1, vault.P256SigningKey, nil
	})
	if err == nil {
		t.Error("a whole key on two vaults of three was accepted")
	}
	// A vault that fails is never left out, whatever the key.
	_, err = memberPolicies([]string{"a", "b"}, func(ep string) (json.RawMessage, uint32, vault.KeyType, error) {
		if ep == "a" {
			return nil, 0, "", errors.New("dial: timeout")
		}
		return json.RawMessage(`{"version":1}`), 1, vault.P256SigningKey, nil
	})
	if err == nil {
		t.Error("a vault that failed was left out")
	}
}
