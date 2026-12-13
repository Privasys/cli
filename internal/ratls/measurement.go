// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	rc "enclave-os-mini/clients/go/ratls"
)

// tdxRegisterLen is the length of a TDX measurement register.
const tdxRegisterLen = 48

// snpMeasurementLen is the length of the SEV-SNP MEASUREMENT.
const snpMeasurementLen = 48

// Measurement is what identifies the code an enclave booted, whatever its TEE:
//   - SGX: MRENCLAVE;
//   - TDX: MRTD, RTMR1 and RTMR2 together. An RTMR is a running hash that the
//     software already in the TD extends, so RTMR2 (kernel, initrd, command
//     line) says nothing unless the firmware (MRTD) and the boot loader
//     (RTMR1) that extended it are the expected ones too: other firmware can
//     replay any RTMR2. The vaults and the app dependencies pin the same three;
//   - SEV-SNP: MEASUREMENT.
type Measurement struct {
	TEE                rc.TeeType
	MRENCLAVE          []byte // SGX
	MRTD, RTMR1, RTMR2 []byte // TDX
	SNP                []byte // SEV-SNP
}

// ParseMeasurement reads the text form of a measurement, as String writes it
// and `apps attest` prints it: "sgx:<mrenclave>", "tdx:<mrtd>:<rtmr1>:<rtmr2>"
// or "snp:<measurement>", all hex. A bare 32-byte value is an MRENCLAVE. A
// bare 48-byte value is refused: it could be any single TDX register.
func ParseMeasurement(s string) (Measurement, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if !strings.Contains(s, ":") {
		if b, err := hexLen(s, 32); err == nil {
			return Measurement{TEE: rc.TeeTypeSGX, MRENCLAVE: b}, nil
		}
		return Measurement{}, errors.New("a measurement is sgx:<mrenclave>, tdx:<mrtd>:<rtmr1>:<rtmr2> (the three together) or snp:<measurement>, in hex, as `privasys apps attest` prints it")
	}
	parts := strings.Split(s, ":")
	family, values := parts[0], parts[1:]
	m := Measurement{}
	var dst []*[]byte
	size := tdxRegisterLen
	switch family {
	case "sgx":
		m.TEE, dst, size = rc.TeeTypeSGX, []*[]byte{&m.MRENCLAVE}, 32
	case "tdx":
		m.TEE, dst = rc.TeeTypeTDX, []*[]byte{&m.MRTD, &m.RTMR1, &m.RTMR2}
	case "snp":
		m.TEE, dst, size = rc.TeeTypeSEVSNP, []*[]byte{&m.SNP}, snpMeasurementLen
	default:
		return Measurement{}, fmt.Errorf("measurement type %q is not sgx, tdx or snp", family)
	}
	if len(values) != len(dst) {
		return Measurement{}, fmt.Errorf("a %s measurement has %d value(s), not %d", family, len(dst), len(values))
	}
	for i, v := range values {
		b, err := hexLen(v, size)
		if err != nil {
			return Measurement{}, fmt.Errorf("value %d of the %s measurement: %w", i+1, family, err)
		}
		*dst[i] = b
	}
	return m, nil
}

// String is the text form ParseMeasurement reads. The sgx and tdx forms are
// the canonical ones of the app dependencies (ra-tls-clients).
func (m Measurement) String() string {
	switch m.TEE {
	case rc.TeeTypeSGX:
		return "sgx:" + hex.EncodeToString(m.MRENCLAVE)
	case rc.TeeTypeTDX:
		return "tdx:" + hex.EncodeToString(m.MRTD) + ":" + hex.EncodeToString(m.RTMR1) + ":" + hex.EncodeToString(m.RTMR2)
	case rc.TeeTypeSEVSNP:
		return "snp:" + hex.EncodeToString(m.SNP)
	}
	return ""
}

// measurementOf reads the measurement out of a raw quote.
func measurementOf(tee rc.TeeType, quote []byte) (Measurement, error) {
	m := Measurement{TEE: tee}
	switch tee {
	case rc.TeeTypeSGX:
		off, end, size := rc.SGXReportMRENCLAVEOff, rc.SGXReportMRENCLAVEEnd, rc.SGXReportSize
		if rc.DetectSgxFormat(quote) == rc.SgxFormatDcapV3 {
			off, end, size = rc.SGXQuoteMRENCLAVEOff, rc.SGXQuoteMRENCLAVEEnd, rc.SGXQuoteMinSize
		}
		if len(quote) < size {
			return Measurement{}, errors.New("the SGX quote is truncated")
		}
		m.MRENCLAVE = bytes.Clone(quote[off:end])
	case rc.TeeTypeTDX:
		if len(quote) < rc.TDXQuoteMinSize {
			return Measurement{}, errors.New("the TDX quote is truncated")
		}
		m.MRTD = bytes.Clone(quote[rc.TDXQuoteMRTDOff:rc.TDXQuoteMRTDEnd])
		m.RTMR1 = bytes.Clone(quote[rc.TDXQuoteRTMR1Off:rc.TDXQuoteRTMR1End])
		m.RTMR2 = bytes.Clone(quote[rc.TDXQuoteRTMR2Off:rc.TDXQuoteRTMR2End])
	case rc.TeeTypeSEVSNP:
		if len(quote) < rc.SEVSNPReportMinSize {
			return Measurement{}, errors.New("the SEV-SNP report is truncated")
		}
		m.SNP = bytes.Clone(quote[rc.SEVSNPMeasurementOff:rc.SEVSNPMeasurementEnd])
	default:
		return Measurement{}, fmt.Errorf("no measurement is known for %s evidence", tee)
	}
	return m, nil
}

// RecordedMeasurement is the measurement the control plane records for the
// host of a deployment.
func RecordedMeasurement(deployment map[string]interface{}) (Measurement, error) {
	var m Measurement
	var err error
	switch {
	case str(deployment, "enclave_mrtd") != "":
		m.TEE = rc.TeeTypeTDX
		for _, f := range []struct {
			field string
			dst   *[]byte
		}{{"enclave_mrtd", &m.MRTD}, {"enclave_rtmr1", &m.RTMR1}, {"enclave_rtmr2", &m.RTMR2}} {
			if *f.dst, err = hexLen(str(deployment, f.field), tdxRegisterLen); err != nil {
				return Measurement{}, fmt.Errorf("the platform's %s: %w", f.field, err)
			}
		}
	case str(deployment, "enclave_mrenclave") != "":
		m.TEE = rc.TeeTypeSGX
		if m.MRENCLAVE, err = hexLen(str(deployment, "enclave_mrenclave"), 32); err != nil {
			return Measurement{}, fmt.Errorf("the platform's enclave_mrenclave: %w", err)
		}
	default:
		return Measurement{}, errors.New("the platform gave no recorded measurement for the app's host (this platform version cannot pin it yet)")
	}
	return m, nil
}

// valid reports whether every register of the TEE is there.
func (m Measurement) valid() error {
	switch m.TEE {
	case rc.TeeTypeTDX:
		if len(m.MRTD) != tdxRegisterLen || len(m.RTMR1) != tdxRegisterLen || len(m.RTMR2) != tdxRegisterLen {
			return errors.New("the pin lacks a TDX measurement (MRTD, RTMR1 and RTMR2 are all needed)")
		}
	case rc.TeeTypeSGX:
		if len(m.MRENCLAVE) != 32 {
			return errors.New("the pin lacks the MRENCLAVE")
		}
	case rc.TeeTypeSEVSNP:
		if len(m.SNP) != snpMeasurementLen {
			return errors.New("the pin lacks the SEV-SNP measurement")
		}
	default:
		return errors.New("the pin names no TEE")
	}
	return nil
}

// policy is a verification policy for exactly this measurement, the quote
// verified by the attestation server of qv. AllowDebugImages stays false: a
// non-production image is refused unless the call names the test platform
// (withImages).
func (m Measurement) policy(qv rc.QuoteVerification, oids ...rc.ExpectedOid) *rc.VerificationPolicy {
	return &rc.VerificationPolicy{
		TEE: m.TEE, MRENCLAVE: m.MRENCLAVE, MRTD: m.MRTD, RTMR1: m.RTMR1, RTMR2: m.RTMR2, Measurement: m.SNP,
		QuoteVerification: qv,
		ExpectedOids:      oids,
	}
}

// withImages lets a non-production image profile past the verifier for a
// call to the test platform (dev true); checkImageProfile then accepts
// "dev" alone. It never admits a debug enclave or TD: the verifier refuses
// those whatever the flag says.
func withImages(pol *rc.VerificationPolicy, dev bool) *rc.VerificationPolicy {
	pol.AllowDebugImages = dev
	return pol
}
