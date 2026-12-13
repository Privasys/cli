// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"testing"

	rc "enclave-os-mini/clients/go/ratls"
)

// OID 5.4.11 marks a development build whatever its value; without it nothing
// is said either way.
func TestDevBuildIsAnyValueOfTheOID(t *testing.T) {
	for _, v := range [][]byte{[]byte("dev"), []byte("Development"), {}, {0x00}} {
		if !DevBuild([]rc.OidExtension{{OID: rc.OidWorkloadDevBuild, Value: v}}) {
			t.Errorf("value %q was not taken as a development build", v)
		}
	}
	if DevBuild([]rc.OidExtension{{OID: rc.OidWorkloadAppID, Value: []byte("dev")}}) || DevBuild(nil) {
		t.Error("a certificate without 5.4.11 was taken as a development build")
	}
}
