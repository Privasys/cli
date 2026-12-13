// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"sync"
	"testing"

	rc "enclave-os-mini/clients/go/ratls"
)

func profileOids(v ...string) []rc.OidExtension {
	var out []rc.OidExtension
	for _, s := range v {
		out = append(out, rc.OidExtension{OID: rc.OidImageProfile, Value: []byte(s)})
	}
	return out
}

// Production refuses a dev image; the test platform accepts it. Neither
// accepts any other profile or a leaf carrying the profile twice, and
// "required" refuses a leaf without one.
func TestCheckImageProfile(t *testing.T) {
	cases := []struct {
		name     string
		oids     []rc.OidExtension
		required bool
		prod     bool // accepted for a production call
		test     bool // accepted for a test-platform call
	}{
		{"production", profileOids("production"), false, true, true},
		{"dev", profileOids("dev"), false, false, true},
		{"debug", profileOids("debug"), false, false, false},
		{"padded dev", profileOids("dev "), false, false, false},
		{"empty", profileOids(""), false, false, false},
		{"absent", nil, false, true, true},
		{"absent, required", nil, true, false, false},
		{"dev, required", profileOids("dev"), true, false, true},
		{"production then debug", profileOids("production", "debug"), false, false, false},
		{"debug then production", profileOids("debug", "production"), false, false, false},
		{"production twice", profileOids("production", "production"), false, false, false},
		{"dev then production", profileOids("dev", "production"), true, false, false},
	}
	for _, c := range cases {
		for _, dev := range []bool{false, true} {
			want := c.prod
			if dev {
				want = c.test
			}
			if err := checkImageProfile(c.oids, c.required, dev); (err == nil) != want {
				t.Errorf("%s (test platform %v): err = %v, want ok=%v", c.name, dev, err, want)
			}
		}
	}
}

// The policy follows the call, not the process: a production policy built
// after a test-platform one in the same process is still strict.
func TestPolicyImagesFollowTheCall(t *testing.T) {
	pin := validManagerParams()
	pin.DevImages = true
	test, err := managerPolicy(pin)
	if err != nil {
		t.Fatal(err)
	}
	if !test.AllowDebugImages || len(test.ExpectedOids) != 1 {
		t.Errorf("test-platform manager policy = allow %v, %d OIDs", test.AllowDebugImages, len(test.ExpectedOids))
	}
	pin.DevImages = false
	prod, err := managerPolicy(pin)
	if err != nil {
		t.Fatal(err)
	}
	if prod.AllowDebugImages || len(prod.ExpectedOids) != 2 {
		t.Errorf("production manager policy after a test one = allow %v, %d OIDs", prod.AllowDebugImages, len(prod.ExpectedOids))
	}
	if (Measurement{}).policy(rc.QuoteVerification{}).AllowDebugImages {
		t.Error("a measurement policy allows non-production images by default")
	}
}

// The enclave manager (apps logs) takes a dev image only on a test-platform
// call, as apps call and attest do, and still needs the profile present,
// known and single. Test and production checks run interleaved and in
// parallel in one process, as a long-lived MCP server would run them.
func TestManagerDevImageOnlyForTestCalls(t *testing.T) {
	base := validManagerParams()
	id := pkix.Extension{Id: profileTestOID(t, rc.OidEnclaveInstanceID), Value: base.EnclaveID}
	profile := func(v string) pkix.Extension {
		return pkix.Extension{Id: profileTestOID(t, rc.OidImageProfile), Value: []byte(v)}
	}
	cases := []struct {
		name       string
		exts       []pkix.Extension
		prod, test bool
	}{
		{"production", []pkix.Extension{profile("production"), id}, true, true},
		{"dev", []pkix.Extension{profile("dev"), id}, false, true},
		{"no profile", []pkix.Extension{id}, false, false},
		{"debug", []pkix.Extension{profile("debug"), id}, false, false},
		{"padded", []pkix.Extension{profile("production "), id}, false, false},
	}
	// The leaves are made here: t.Fatal must not run in the goroutines.
	certs := make([]*x509.Certificate, len(cases))
	for i, c := range cases {
		certs[i] = profileTestLeaf(t, c.exts)
	}
	check := func(i int, dev bool) error {
		p := base
		p.DevImages = dev
		pol, err := managerPolicy(p)
		if err != nil {
			return err
		}
		info, err := rc.VerifyCertificateExtensions(certs[i], pol)
		if err == nil {
			err = checkImageProfile(info.CustomOids, true, dev)
		}
		return err
	}
	var wg sync.WaitGroup
	for round := 0; round < 20; round++ {
		for i, c := range cases {
			for _, dev := range []bool{true, false} { // a test call, then a production one
				wg.Add(1)
				go func(i int, dev bool, want bool) {
					defer wg.Done()
					if err := check(i, dev); (err == nil) != want {
						t.Errorf("%s (test platform %v): err = %v, want ok=%v", cases[i].name, dev, err, want)
					}
				}(i, dev, map[bool]bool{false: c.prod, true: c.test}[dev])
			}
		}
	}
	wg.Wait()
}
