// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	rc "enclave-os-mini/clients/go/ratls"
)

// ManagerParams configures a read from an enclave's manager.
type ManagerParams struct {
	Host       string // address to dial (the enclave's gateway host)
	Port       int    // 0 = 443
	ServerName string // SNI + Host header: "<enclave>-mgr.<app domain>"
	// EnclaveID is the control plane's enclave id (16-byte UUID): the
	// manager's certificate must carry it (OID 1.3).
	EnclaveID []byte
	// Runtime is the measurement the control plane records for that enclave's
	// runtime (TDX): the quote must match it, so only our runtime on that
	// enclave is sent the bearer, not any TD that claims its id.
	Runtime      Measurement
	AttServerURL string // required: the quote is verified remotely
	AttServerTok string
	Path         string // request path, with its query
	Bearer       string // the caller's own platform token
	// MaxBytes caps what is read from the body (0 = no cap).
	MaxBytes int64
	// DevImages accepts the test platform: its machines' certificates and a
	// dev image (OID 1.2 "dev"). Set only for the test
	// platform (see checkImageProfile).
	DevImages bool
}

// managerPolicy is everything the manager must prove before it is sent the
// bearer: a TDX quote verified by the attestation server, the recorded
// runtime measurements, the image profile, and the enclave id. The image
// profile (OID 1.2) must be PRESENT: the verifier on its own accepts a leaf
// without it (images older than the marker), but every runtime that serves
// logs (1.3 on the manager leaf) also carries 1.2. It must be "production",
// or on the test platform "dev" (checkImageProfile, run by managerGet, as
// for apps call and attest). The chain to the Privasys fleet anchors is
// checked during the handshake (connect).
func managerPolicy(p ManagerParams) (*rc.VerificationPolicy, error) {
	if len(p.EnclaveID) != 16 {
		return nil, errors.New("the enclave id is not a 16-byte UUID")
	}
	if p.Runtime.TEE != rc.TeeTypeTDX {
		return nil, errors.New("the platform gave no TDX measurement for the enclave")
	}
	if err := p.Runtime.valid(); err != nil {
		return nil, err
	}
	qv, err := QuoteVerification(p.AttServerURL, p.AttServerTok)
	if err != nil {
		return nil, err
	}
	oids := []rc.ExpectedOid{{OID: rc.OidEnclaveInstanceID, ExpectedValue: p.EnclaveID}}
	if !p.DevImages {
		oids = append(oids, rc.ExpectedOid{OID: rc.OidImageProfile, ExpectedValue: []byte(productionProfile)})
	}
	return withImages(p.Runtime.policy(qv, oids...), p.DevImages), nil
}

// ManagerError is a non-200 answer from the manager: its status and the
// "error" field of a JSON body, if it had one (never written to out).
type ManagerError struct {
	Status int
	Error  string
}

// ManagerGet attests the manager and, only once its chain, quote,
// measurements and enclave id all verify, sends one GET with the caller's
// bearer. A 200 body is copied to out; any other answer is returned as a
// ManagerError with nothing written to out.
func ManagerGet(ctx context.Context, p ManagerParams, out io.Writer) (*ManagerError, error) {
	st, msg, err := managerGet(ctx, p, out)
	if err != nil || st == http.StatusOK {
		return nil, err
	}
	return &ManagerError{Status: st, Error: msg}, nil
}

func managerGet(ctx context.Context, p ManagerParams, out io.Writer) (int, string, error) {
	policy, err := managerPolicy(p)
	if err != nil {
		return 0, "", Refused("the enclave manager cannot be verified, so nothing was sent: %w", err)
	}
	client, err := connectVerified(endpoint{host: p.Host, port: p.Port, serverName: p.ServerName, challenge: NewNonce(), timeout: 60 * time.Second, requireImageProfile: true, devImages: p.DevImages}, policy)
	if err != nil {
		return 0, "", err
	}
	defer client.Close()

	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+p.Bearer)
	resp, err := client.HTTPDoHeader(http.MethodGet, p.Path, p.ServerName, nil, hdr)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Only the "error" field of a small JSON body is kept, to tell the
		// owner why; the body itself is never written out.
		var e struct {
			Error string `json:"error"`
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		if json.Unmarshal(data, &e) != nil {
			e.Error = ""
		}
		return resp.StatusCode, e.Error, nil
	}
	var body io.Reader = resp.Body
	if p.MaxBytes > 0 {
		body = io.LimitReader(resp.Body, p.MaxBytes)
	}
	_, err = io.Copy(out, body)
	return resp.StatusCode, "", err
}
