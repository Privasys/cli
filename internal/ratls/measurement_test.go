// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	rc "enclave-os-mini/clients/go/ratls"
)

// testQuote is a raw quote of the family with a distinct byte per register.
func testQuote(tee rc.TeeType) []byte {
	fill := func(q []byte, off, end int, b byte) { copy(q[off:end], bytes.Repeat([]byte{b}, end-off)) }
	switch tee {
	case rc.TeeTypeSGX:
		q := make([]byte, rc.SGXQuoteMinSize)
		q[0] = 3 // DCAP quote v3
		fill(q, rc.SGXQuoteMRENCLAVEOff, rc.SGXQuoteMRENCLAVEEnd, 0x44)
		return q
	case rc.TeeTypeTDX:
		q := make([]byte, rc.TDXQuoteMinSize)
		fill(q, rc.TDXQuoteMRTDOff, rc.TDXQuoteMRTDEnd, 0x11)
		fill(q, rc.TDXQuoteRTMR1Off, rc.TDXQuoteRTMR1End, 0x22)
		fill(q, rc.TDXQuoteRTMR2Off, rc.TDXQuoteRTMR2End, 0x33)
		return q
	default:
		q := make([]byte, rc.SEVSNPReportMinSize)
		fill(q, rc.SEVSNPMeasurementOff, rc.SEVSNPMeasurementEnd, 0x55)
		return q
	}
}

var testMRs = map[rc.TeeType]string{
	rc.TeeTypeSGX:    "sgx:" + strings.Repeat("44", 32),
	rc.TeeTypeTDX:    "tdx:" + strings.Repeat("11", 48) + ":" + strings.Repeat("22", 48) + ":" + strings.Repeat("33", 48),
	rc.TeeTypeSEVSNP: "snp:" + strings.Repeat("55", 48),
}

// What attest prints is what --mr takes, for every TEE.
func TestMeasurementRoundTrip(t *testing.T) {
	for tee, want := range testMRs {
		m, err := measurementOf(tee, testQuote(tee))
		if err != nil || m.String() != want || m.valid() != nil {
			t.Errorf("%s: %q, %v", tee, m, err)
		}
		back, err := ParseMeasurement(" " + strings.ToUpper(want[:3]) + want[3:] + "\n")
		if err != nil || back.String() != want || back.TEE != tee {
			t.Errorf("%s parsed back: %q, %v", tee, back, err)
		}
		if _, err := measurementOf(tee, testQuote(tee)[:100]); err == nil {
			t.Errorf("%s: a truncated quote gave a measurement", tee)
		}
	}
	if m, err := ParseMeasurement(strings.Repeat("44", 32)); err != nil || m.TEE != rc.TeeTypeSGX {
		t.Errorf("a bare MRENCLAVE: %+v, %v", m, err)
	}
}

func TestParseMeasurementRefusesAnythingPartial(t *testing.T) {
	r48 := strings.Repeat("11", 48)
	for name, s := range map[string]string{
		"empty": " ", "not hex": "zz", "one TDX register": r48, "RTMR2 alone": "tdx:" + r48, "two of three": "tdx:" + r48 + ":" + r48,
		"an empty register": "tdx:" + r48 + "::" + r48, "four": "tdx:" + r48 + ":" + r48 + ":" + r48 + ":" + r48,
		"short": "sgx:44", "unknown type": "nitro:" + r48, "SGX length for SNP": "snp:" + strings.Repeat("44", 32),
	} {
		if m, err := ParseMeasurement(s); err == nil {
			t.Errorf("%s: accepted as %q", name, m)
		}
	}
}

// An expectation that does not hold is a mismatch, also when the enclave is of
// another type (it used to be skipped).
func TestExpectMeasurement(t *testing.T) {
	info := func(tee rc.TeeType) rc.CertInfo { return rc.CertInfo{Quote: &rc.QuoteInfo{Raw: testQuote(tee)}} }
	for tee := range testMRs {
		for other, mr := range testMRs {
			m, _ := ParseMeasurement(mr)
			if err := expectMeasurement(&m, tee, info(tee)); (err == nil) != (tee == other) {
				t.Errorf("%s enclave, %s expected: %v", tee, other, err)
			}
		}
	}
	for i, r := range []string{"11", "22", "33"} {
		regs := strings.Split(testMRs[rc.TeeTypeTDX], ":")
		regs[i+1] = strings.Repeat("99", 48)
		m, _ := ParseMeasurement(strings.Join(regs, ":"))
		if expectMeasurement(&m, rc.TeeTypeTDX, info(rc.TeeTypeTDX)) == nil {
			t.Errorf("a different register (%s) matched", r)
		}
	}
	m, _ := ParseMeasurement(testMRs[rc.TeeTypeTDX])
	if expectMeasurement(&m, rc.TeeTypeTDX, rc.CertInfo{}) == nil {
		t.Error("no quote matched")
	}
	if err := expectMeasurement(nil, rc.TeeTypeTDX, rc.CertInfo{}); err != nil {
		t.Errorf("nothing expected: %v", err)
	}
}

// A bad --mr or an incomplete pin is refused before any connection.
func TestVerifyRefusesWhatItCannotCheck(t *testing.T) {
	for name, p := range map[string]Params{
		"typo in mr":            {ExpectMR: "sgx:zz"},
		"blank mr":              {ExpectMR: " "},
		"no attestation server": {},
		"partial pin":           {Pin: &AppPin{Measurement: Measurement{TEE: rc.TeeTypeTDX}, AppID: make([]byte, 16), CodeHash: make([]byte, 32)}},
	} {
		p.Host, p.ServerName = "192.0.2.1", "app.example"
		if name != "no attestation server" {
			p.AttServerURL = "https://as.example/verify"
		}
		if _, err := Verify(context.Background(), p); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMeasurementInfoCarriesTheVerdict(t *testing.T) {
	info := rc.CertInfo{Quote: &rc.QuoteInfo{Raw: testQuote(rc.TeeTypeTDX)}}
	m := measurementInfo(rc.TeeTypeTDX, info, false)
	if m == nil || m.Verified || m.MR != testMRs[rc.TeeTypeTDX] || m.RTMR2 != strings.Repeat("33", 48) || m.MRENCLAVE != "" {
		t.Errorf("info = %+v", m)
	}
}
