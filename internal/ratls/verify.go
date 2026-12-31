// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package ratls is the CLI's client-side RA-TLS verifier. It connects directly
// to an enclave (through the gateway's L4 splice), obtains its evidence after
// the handshake (RA-TLS v2, challenge mode binds it to the connection), and verifies the attestation quote against the attestation server — so the
// CLI trusts the enclave's hardware attestation, not the control plane.
package ratls

import (
	"context"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	rc "enclave-os-mini/clients/go/ratls"
)

// OIDNetworkEgress is the workload's network rules (OID 5.3): UTF-8,
// "proxy-only sha256:<hex>", absent when the workload has none.
const OIDNetworkEgress = "1.3.6.1.4.1.65230.5.3"

// OID is a parsed certificate OID extension.
type OID struct {
	OID      string `json:"oid"`
	Label    string `json:"label"`
	ValueHex string `json:"value_hex"`
}

// Result is the outcome of a direct, client-side attestation.
type Result struct {
	Host        string `json:"host"`
	TLSVersion  string `json:"tls_version"`
	CipherSuite string `json:"cipher_suite"`
	// KeyExchangeGroup is the negotiated TLS key-exchange group, e.g.
	// X25519MLKEM768 (hybrid post-quantum).
	KeyExchangeGroup string `json:"key_exchange_group,omitempty"`
	// TestPlatformAccepted is true when the test platform's machines were
	// accepted as well as production's. It does not say which this one is.
	TestPlatformAccepted bool   `json:"test_platform_accepted,omitempty"`
	Challenged           bool   `json:"challenged"`
	NonceHex             string `json:"nonce_hex,omitempty"`
	QuoteType            string `json:"quote_type"`
	QuoteOID             string `json:"quote_oid"`
	ReportDataHex        string `json:"report_data_hex,omitempty"`
	// Measurement is what the quote says the enclave booted.
	Measurement *MeasurementInfo `json:"measurement,omitempty"`
	// AppChecked is true when the evidence was also checked against the app's
	// running deployment (Params.Pin): the recorded measurement, the app id and
	// the version's code hash. False means only what the quote itself proves.
	AppChecked   bool   `json:"app_checked"`
	PubKeySHA256 string `json:"pubkey_sha256"`
	CustomOIDs   []OID  `json:"custom_oids,omitempty"`
	// KeyExportable is OID 6.2 read strictly: "exportable", "not exportable"
	// or "unknown" (absent, repeated, or not one of the two DER booleans).
	// Set only when the certificate names a workload key (6.1) or has 6.2.
	// DevBuild is true when the certificate carries OID 5.4.11 (Development
	// Build), with any value: the app says this build is not production. It
	// is the app's own statement, so its absence proves nothing.
	DevBuild      bool     `json:"dev_build,omitempty"`
	KeyExportable string   `json:"key_exportable,omitempty"`
	QuoteStatus   string   `json:"quote_status,omitempty"`
	TcbDate       string   `json:"tcb_date,omitempty"`
	AdvisoryIDs   []string `json:"advisory_ids,omitempty"`
	// Platform identity the attestation server read from the verified evidence
	// (PCK Platform Instance ID, else PPID; SEV-SNP CHIP_ID), the value an
	// --allowed-platform entry is matched against.
	PlatformID         string `json:"platform_id,omitempty"`
	PlatformInstanceID string `json:"platform_instance_id,omitempty"`
	PPID               string `json:"ppid,omitempty"`
	FMSPC              string `json:"fmspc,omitempty"`
	// PlatformFromQuote is true when the identity was read from the PCK certificate
	// inside the quote (and cross-checked with the attestation server), false when only
	// the server reported it.
	PlatformFromQuote bool   `json:"platform_from_quote,omitempty"`
	GPU               *GPU   `json:"gpu,omitempty"`
	Verified          bool   `json:"verified"`
	VerifyError       string `json:"verify_error,omitempty"`
	CertPEM           string `json:"-"`
	QuoteRaw          []byte `json:"-"`
}

// MeasurementInfo is the measurement read from the quote, in hex. MR is the
// whole of it as one value, the form --mr takes; the registers are the same
// bytes apart. Verified repeats the verdict next to the values: when false,
// they are only what the peer claims.
type MeasurementInfo struct {
	MR          string `json:"mr"`
	MRENCLAVE   string `json:"mrenclave,omitempty"`
	MRTD        string `json:"mrtd,omitempty"`
	RTMR1       string `json:"rtmr1,omitempty"`
	RTMR2       string `json:"rtmr2,omitempty"`
	Measurement string `json:"measurement,omitempty"` // SEV-SNP MEASUREMENT
	Verified    bool   `json:"verified"`
}

// GPU is the NVIDIA Confidential-Computing attestation verdict, present when the
// enclave's certificate carries GPU evidence (the tdx-gpu combined case) and it
// was verified against the attestation server.
type GPU struct {
	Verified bool `json:"verified"`
	// MeasurementsVerified is true only once firmware/VBIOS measurements are
	// matched against a signed NVIDIA RIM. Verified can hold (genuine device,
	// CC mode, authentic report) while this is still false.
	MeasurementsVerified bool   `json:"measurements_verified"`
	UUID                 string `json:"uuid,omitempty"`
	Driver               string `json:"driver,omitempty"`
	VBIOS                string `json:"vbios,omitempty"`
	CCEnvironment        string `json:"cc_environment,omitempty"`
}

// Params configures a direct verification.
type Params struct {
	Host         string // enclave gateway FQDN
	Port         int    // usually 443
	ServerName   string // SNI (the workload hostname)
	Challenge    []byte // nil => deterministic mode
	AttServerURL string // attestation server verify endpoint (quote verification)
	AttServerTok string // required with the Privasys server, sent to no other
	// Pin, when set, is the app the enclave must be serving (apptarget.Resolve):
	// the same checks a call makes before it sends anything.
	Pin *AppPin
	// ExpectMR, when set, is the measurement the caller expects, in the form
	// ParseMeasurement reads. It is checked whatever the pin says.
	ExpectMR string
	// AllowedPlatformIDs pins the physical machines the evidence may come from
	// (hex, matched by the attestation server and the SDK against the platform
	// identity of the verified evidence). Needs AttServerURL.
	AllowedPlatformIDs []string
	// DevImages accepts the test platform: its machines' certificates and a
	// dev image (OID 1.2 "dev"). Set only for the test
	// platform (see checkImageProfile).
	DevImages bool
}

// teeOf maps the evidence family of a connection to the TEE type the
// verification policy expects. An unknown family keeps the zero value (SGX),
// which the verifier refuses as a mismatch.
func teeOf(ev *rc.Evidence) rc.TeeType {
	if ev != nil {
		switch ev.TEE {
		case "tdx", "tdx-gpu":
			return rc.TeeTypeTDX
		case "sev-snp":
			return rc.TeeTypeSEVSNP
		}
	}
	return rc.TeeTypeSGX
}

// Verify connects to the enclave, (optionally) challenges it, and verifies its
// RA-TLS certificate. The returned Result is populated even when verification
// fails (VerifyError set, Verified false) so callers can show what was seen.
func Verify(ctx context.Context, p Params) (*Result, error) {
	// An expectation that cannot be checked is refused, never dropped.
	var expect *Measurement
	if p.ExpectMR != "" {
		m, err := ParseMeasurement(p.ExpectMR)
		if err != nil {
			return nil, Refused("the expected measurement: %w", err)
		}
		expect = &m
	}
	qv, err := QuoteVerification(p.AttServerURL, p.AttServerTok)
	if err != nil {
		return nil, err
	}
	if p.Pin != nil {
		if err := p.Pin.valid(); err != nil {
			return nil, Refused("the app cannot be pinned: %w", err)
		}
	}
	if p.Port == 0 {
		p.Port = 443
	}
	client, err := connect(endpoint{host: p.Host, port: p.Port, serverName: p.ServerName, challenge: p.Challenge, timeout: 20 * time.Second, devImages: p.DevImages})
	if err != nil {
		return nil, err
	}
	defer client.Close()

	res := &Result{
		Host:                 fmt.Sprintf("%s:%d", p.Host, p.Port),
		TLSVersion:           client.TLSVersion(),
		CipherSuite:          client.CipherSuite(),
		KeyExchangeGroup:     client.KeyExchangeGroup(),
		Challenged:           len(p.Challenge) > 0,
		TestPlatformAccepted: client.TestPlatformAccepted(),
	}
	if ev := client.Evidence(); ev != nil && len(ev.Context) > 0 {
		res.NonceHex = hex.EncodeToString(ev.Context)
	}
	if ders := client.PeerCertificatesDER(); len(ders) > 0 {
		res.CertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ders[0]}))
	}

	// The evidence family decides the policy's TEE type; the inspection keeps
	// the unverified evidence for display when verification fails.
	pre := client.InspectCert()

	tee := teeOf(client.Evidence())
	policy := &rc.VerificationPolicy{TEE: tee}
	if p.Pin != nil {
		policy = p.Pin.policy(qv)
	} else {
		policy.QuoteVerification = qv
	}
	policy.AllowedPlatformIDs = p.AllowedPlatformIDs
	withImages(policy, p.DevImages)

	info, verr := client.VerifyCertificate(policy)
	if verr == nil {
		verr = checkImageProfile(info.CustomOids, false, p.DevImages)
	}
	if verr == nil {
		verr = expectMeasurement(expect, tee, info)
	} else {
		info = pre // fall back to the unverified inspection for display
	}
	res.Verified = verr == nil
	res.AppChecked = res.Verified && p.Pin != nil
	if verr != nil {
		res.VerifyError = verr.Error()
	}

	res.Measurement = measurementInfo(tee, info, res.Verified)
	fill(res, info)
	return res, nil
}

// expectMeasurement compares the verified quote with the measurement the
// caller asked for. A quote of another TEE is a mismatch, not a skipped check.
func expectMeasurement(expect *Measurement, tee rc.TeeType, info rc.CertInfo) error {
	if expect == nil {
		return nil
	}
	if info.Quote == nil {
		return errors.New("the enclave gave no quote to compare with the expected measurement")
	}
	got, err := measurementOf(tee, info.Quote.Raw)
	if err != nil {
		return err
	}
	if got.String() != expect.String() {
		return fmt.Errorf("measurement mismatch: got %s, expected %s", got, expect)
	}
	return nil
}

// measurementInfo is the measurement of the quote for display, nil when there
// is none to read.
func measurementInfo(tee rc.TeeType, info rc.CertInfo, verified bool) *MeasurementInfo {
	if info.Quote == nil {
		return nil
	}
	m, err := measurementOf(tee, info.Quote.Raw)
	if err != nil {
		return nil
	}
	return &MeasurementInfo{MR: m.String(), Verified: verified,
		MRENCLAVE: hex.EncodeToString(m.MRENCLAVE),
		MRTD:      hex.EncodeToString(m.MRTD), RTMR1: hex.EncodeToString(m.RTMR1), RTMR2: hex.EncodeToString(m.RTMR2),
		Measurement: hex.EncodeToString(m.SNP)}
}

func fill(res *Result, info rc.CertInfo) {
	res.PubKeySHA256 = info.PubKeySHA256
	if info.Quote != nil {
		res.QuoteOID = info.Quote.OID
		res.QuoteType = info.Quote.Label
		res.ReportDataHex = hex.EncodeToString(info.Quote.ReportData)
		res.QuoteRaw = info.Quote.Raw
	}
	for _, o := range info.CustomOids {
		label := o.Label
		if o.OID == OIDNetworkEgress {
			// The pinned registry still labels 5.3 Reserved.
			label = "Network rules (egress)"
		}
		res.CustomOIDs = append(res.CustomOIDs, OID{OID: o.OID, Label: label, ValueHex: hex.EncodeToString(o.Value)})
	}
	res.KeyExportable = keyExportable(info.CustomOids)
	res.DevBuild = DevBuild(info.CustomOids)
	if info.QuoteVerification != nil {
		res.QuoteStatus = string(info.QuoteVerification.Status)
		res.TcbDate = info.QuoteVerification.TcbDate
		res.AdvisoryIDs = info.QuoteVerification.AdvisoryIDs
		res.PlatformID = info.QuoteVerification.PlatformID()
		res.PlatformInstanceID = info.QuoteVerification.PlatformInstanceID
		res.PPID = info.QuoteVerification.PPID
		res.FMSPC = info.QuoteVerification.FMSPC
		res.PlatformFromQuote = info.QuoteVerification.PlatformFromQuote
	}
	if info.GPUAttestation != nil {
		res.GPU = &GPU{
			Verified:             info.GPUAttestation.Verified,
			MeasurementsVerified: info.GPUAttestation.MeasurementsVerified,
			UUID:                 info.GPUAttestation.GPUUUID,
			Driver:               info.GPUAttestation.Driver,
			VBIOS:                info.GPUAttestation.VBIOS,
			CCEnvironment:        info.GPUAttestation.CCEnvironment,
		}
	}
}

// keyExportable reads OID 6.2 with the SDK's strict reader. Unknown is never
// "not exportable". Empty when the certificate names no workload key.
// DevBuild reports whether the certificate carries OID 5.4.11 (Development
// Build), whatever its value: the build is not production and is never to be
// pinned or treated as production. Its absence proves nothing.
func DevBuild(exts []rc.OidExtension) bool {
	for _, e := range exts {
		if e.OID == rc.OidWorkloadDevBuild {
			return true
		}
	}
	return false
}

func keyExportable(exts []rc.OidExtension) string {
	for _, e := range exts {
		if e.OID == rc.OidWorkloadKeySource || e.OID == rc.OidWorkloadKeyExportable {
			return rc.WorkloadKeyExportable(exts).String()
		}
	}
	return ""
}
