// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"testing"

	rc "enclave-os-mini/clients/go/ratls"
)

// Security's four 6.2 cases, plus a certificate with no workload key.
func TestKeyExportable(t *testing.T) {
	src := rc.OidExtension{OID: rc.OidWorkloadKeySource, Value: []byte("vault:abc")}
	six2 := func(v []byte) rc.OidExtension { return rc.OidExtension{OID: rc.OidWorkloadKeyExportable, Value: v} }
	for _, c := range []struct {
		name string
		exts []rc.OidExtension
		want string
	}{
		{"old storage text", []rc.OidExtension{src, six2([]byte("volume,holder-folders"))}, "unknown"},
		{"absent", []rc.OidExtension{src}, "unknown"},
		{"true", []rc.OidExtension{src, six2([]byte{1, 1, 0xff})}, "exportable"},
		{"false", []rc.OidExtension{src, six2([]byte{1, 1, 0})}, "not exportable"},
		{"no workload key", nil, ""},
	} {
		if got := keyExportable(c.exts); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
