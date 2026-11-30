// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
)

// ExpectHolderApprovals is current with a pinned wallet holder added
// (wire formats §13.1, §13.2): the holder in a manager slot (reused if
// already there), and every rule granting one of ops to a person gaining an
// Approvals condition from that slot, so the holder's phone must approve
// those operations. Nothing else changes, and a rule that already has the
// condition is left as it is. The key's existing conditions stay: the holder
// approves on top of them.
func ExpectHolderApprovals(current json.RawMessage, holderID string, ops []string) (json.RawMessage, error) {
	if !isLowerHex64(holderID) {
		return nil, errors.New("the holder id is 64 lowercase hex digits")
	}
	if len(ops) == 0 {
		return nil, errors.New("name at least one operation the holder approves")
	}
	// The holder always approves rule changes too (wire formats §13.8): the
	// vaults refuse a policy where a sign-in alone could drop the holder.
	asked := ops
	if !containsString(ops, "UpdatePolicy") {
		ops = append(append([]string{}, ops...), "UpdatePolicy")
	}
	doc, err := decodeTree(current)
	if err != nil {
		return nil, fmt.Errorf("the key's current policy: %w", err)
	}
	root, _ := doc.(map[string]any)
	principals, _ := root["principals"].(map[string]any)
	if principals == nil {
		return nil, errors.New("the key's policy has no principals")
	}
	managers, _ := principals["managers"].([]any)
	slot := -1
	for i, m := range managers {
		mm, _ := m.(map[string]any)
		if h, ok := mm["Holder"].(map[string]any); ok && h["holder_id"] == holderID {
			slot = i
		}
	}
	if slot < 0 {
		managers = append(managers, map[string]any{"Holder": map[string]any{"holder_id": holderID}})
		slot = len(managers) - 1
		principals["managers"] = managers
	}
	cond := map[string]any{"Approvals": map[string]any{
		"from":                   []any{map[string]any{"Manager": json.Number(fmt.Sprint(slot))}},
		"min_distinct":           json.Number("1"),
		"distinct_from_proposer": false,
	}}
	rules, _ := root["operations"].([]any)
	matched, askedMatched := 0, 0
	for _, r := range rules {
		rule, _ := r.(map[string]any)
		if !grantsAny(rule, ops) || !namesPerson(rule) {
			continue
		}
		matched++
		if grantsAny(rule, asked) {
			askedMatched++
		}
		requires, _ := rule["requires"].([]any)
		has := false
		for _, c := range requires {
			if reflect.DeepEqual(normaliseNumbers(c), normaliseNumbers(cond)) {
				has = true
			}
		}
		if !has {
			rule["requires"] = append(requires, cond)
		}
	}
	if matched == 0 || askedMatched == 0 {
		return nil, fmt.Errorf("no rule grants %s to a person", strings.Join(asked, " or "))
	}
	return json.Marshal(root)
}

// ExpectHolderRemoval is current with a pinned wallet holder removed (wire
// formats §13.9): every Approvals condition from the holder's manager slot
// alone dropped, and the holder dropped from the managers when it is the last
// one. The vaults accept it only with the holder's own phone approval, which
// the key's rule-change rule requires.
func ExpectHolderRemoval(current json.RawMessage, holderID string) (json.RawMessage, error) {
	if !isLowerHex64(holderID) {
		return nil, errors.New("the holder id is 64 lowercase hex digits")
	}
	doc, err := decodeTree(current)
	if err != nil {
		return nil, fmt.Errorf("the key's current policy: %w", err)
	}
	root, _ := doc.(map[string]any)
	principals, _ := root["principals"].(map[string]any)
	if principals == nil {
		return nil, errors.New("the key's policy has no principals")
	}
	managers, _ := principals["managers"].([]any)
	slot := -1
	for i, m := range managers {
		mm, _ := m.(map[string]any)
		if h, ok := mm["Holder"].(map[string]any); ok && h["holder_id"] == holderID {
			slot = i
		}
	}
	if slot < 0 {
		return nil, errors.New("the key's policy does not name this holder")
	}
	only := normaliseNumbers(map[string]any{"Manager": json.Number(fmt.Sprint(slot))})
	rules, _ := root["operations"].([]any)
	for _, r := range rules {
		rule, _ := r.(map[string]any)
		requires, _ := rule["requires"].([]any)
		kept := make([]any, 0, len(requires))
		for _, c := range requires {
			cm, _ := c.(map[string]any)
			a, isApprovals := cm["Approvals"].(map[string]any)
			from, _ := a["from"].([]any)
			if isApprovals && len(from) == 1 && reflect.DeepEqual(normaliseNumbers(from[0]), only) {
				continue
			}
			if isApprovals {
				for _, f := range from {
					if reflect.DeepEqual(normaliseNumbers(f), only) {
						return nil, errors.New("a rule requires this holder together with others: change that rule by hand")
					}
				}
			}
			kept = append(kept, c)
		}
		rule["requires"] = kept
	}
	if slot == len(managers)-1 {
		principals["managers"] = managers[:slot]
	}
	return json.Marshal(root)
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func grantsAny(rule map[string]any, ops []string) bool {
	list, _ := rule["ops"].([]any)
	for _, o := range list {
		for _, want := range ops {
			if o == want {
				return true
			}
		}
	}
	return false
}

// namesPerson reports whether a rule grants to the owner, a manager or an
// auditor: a TEE never approves with a phone.
func namesPerson(rule map[string]any) bool {
	list, _ := rule["principals"].([]any)
	for _, p := range list {
		if p == "Owner" {
			return true
		}
		if m, ok := p.(map[string]any); ok {
			if _, ok := m["Manager"]; ok {
				return true
			}
			if _, ok := m["Auditor"]; ok {
				return true
			}
		}
	}
	return false
}

// normaliseNumbers makes json.Number and the numbers of a re-marshalled tree
// compare equal.
func normaliseNumbers(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
