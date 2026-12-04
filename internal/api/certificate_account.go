// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package api

import (
	"errors"
	"net/http"
)

// NewCertificateAccountDomains reads the refusal of a key change that would
// give an app with its own domains a new certificate account, which the owner
// has to accept first. Nothing has changed when it is answered. ok is false for
// any other error, and for a refusal that names no domain: there is then
// nothing to show the owner.
func NewCertificateAccountDomains(err error) (domains []string, ok bool) {
	var se *StatusError
	if !errors.As(err, &se) || se.Status != http.StatusConflict {
		return nil, false
	}
	var doc struct {
		Code    string   `json:"code"`
		Domains []string `json:"domains"`
	}
	if se.Decode(&doc) != nil || doc.Code != "new_certificate_account" || len(doc.Domains) == 0 {
		return nil, false
	}
	return doc.Domains, true
}

// acceptCertificateAccount adds the owner's acceptance to a key change's body.
// Without it the field is not sent at all.
func acceptCertificateAccount(body map[string]interface{}, accepted bool) map[string]interface{} {
	if accepted {
		body["accept_new_certificate_account"] = true
	}
	return body
}
