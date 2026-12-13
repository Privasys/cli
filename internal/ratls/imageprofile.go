// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"fmt"

	rc "enclave-os-mini/clients/go/ratls"
)

// Image profiles (OID 1.2) the CLI knows. A production image has no SSH
// daemon or debug tooling; a dev image does, and serves only the test
// platform.
const (
	productionProfile = "production"
	devProfile        = "dev"
)

// The DevImages field of CallParams, ManagerParams and Params says whether
// that one connection accepts a dev image (OID 1.2 "dev"). The caller sets
// it from the endpoint the call is for: true only for the Privasys test
// platform, which runs dev images. It is carried per connection, never held
// by the process, so a long-lived process serving both platforms cannot let
// one call's choice reach another. It covers the image profile alone: a
// debug enclave or TD (the SGX ATTRIBUTES DEBUG bit or the TDX TD attributes
// DEBUG bit) is refused by the verifier on every platform.

// checkImageProfile is the image rule of every attested connection, run
// after the verifier accepted the certificate. On production the verifier
// has already refused any profile but "production". On the test platform
// (dev true), where the verifier is told to let a non-production profile
// through, the profile must still be exactly "production" or "dev". A leaf
// carrying the extension more than once is refused, so it cannot offer a
// friendlier value next to the real one. required says the profile must be
// present (an enclave manager always carries it); otherwise a leaf without
// one (an image older than the marker) passes.
func checkImageProfile(oids []rc.OidExtension, required, dev bool) error {
	var profile *rc.OidExtension
	for i := range oids {
		if oids[i].OID != rc.OidImageProfile {
			continue
		}
		if profile != nil {
			return fmt.Errorf("server's certificate carries the image profile (OID %s) more than once", rc.OidImageProfile)
		}
		profile = &oids[i]
	}
	if profile == nil {
		if required {
			return fmt.Errorf("server's certificate has no image profile (OID %s)", rc.OidImageProfile)
		}
		return nil
	}
	switch v := string(profile.Value); {
	case v == productionProfile:
		return nil
	case v == devProfile && dev:
		return nil
	case v == devProfile:
		return fmt.Errorf("server runs a dev image (OID %s), which only the test platform accepts", rc.OidImageProfile)
	default:
		return fmt.Errorf("server runs an unknown image profile %q (OID %s)", v, rc.OidImageProfile)
	}
}
