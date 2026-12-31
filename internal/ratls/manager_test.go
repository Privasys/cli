// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	rc "enclave-os-mini/clients/go/ratls"
)

func validManagerParams() ManagerParams {
	reg := func(b byte) []byte { return bytes.Repeat([]byte{b}, tdxRegisterLen) }
	return ManagerParams{
		Host: "127.0.0.1", ServerName: "eu-1-mgr.apps.example",
		EnclaveID:    bytes.Repeat([]byte{7}, 16),
		Runtime:      Measurement{TEE: rc.TeeTypeTDX, MRTD: reg(1), RTMR1: reg(2), RTMR2: reg(3)},
		AttServerURL: "https://as.example/verify", AttServerTok: "att",
		Path: "/api/v1/containers/app/logs?stream=stderr", Bearer: "owner-bearer",
	}
}

func TestManagerPolicyPinsTheEnclave(t *testing.T) {
	p := validManagerParams()
	pol, err := managerPolicy(p)
	if err != nil {
		t.Fatal(err)
	}
	if pol.TEE != rc.TeeTypeTDX || !bytes.Equal(pol.MRTD, p.Runtime.MRTD) || !bytes.Equal(pol.RTMR1, p.Runtime.RTMR1) ||
		!bytes.Equal(pol.RTMR2, p.Runtime.RTMR2) || pol.AllowDebugImages || len(pol.QuoteVerification.Base) == 0 {
		t.Errorf("policy = %+v", pol)
	}
	if len(pol.ExpectedOids) != 2 || pol.ExpectedOids[0].OID != rc.OidEnclaveInstanceID ||
		!bytes.Equal(pol.ExpectedOids[0].ExpectedValue, p.EnclaveID) ||
		pol.ExpectedOids[1].OID != rc.OidImageProfile || string(pol.ExpectedOids[1].ExpectedValue) != "production" {
		t.Errorf("expected OIDs = %+v", pol.ExpectedOids)
	}
}

// Every direct command connects this way: fleet chain, fresh bound challenge.
func TestEndpointOptions(t *testing.T) {
	nonce := NewNonce()
	o := endpoint{serverName: "app.example", challenge: nonce}.options()
	if o.Trust != rc.TrustFleet || o.Attestation != rc.AttestationChallenge || !bytes.Equal(o.Context, nonce) || len(nonce) != rc.ContextLen || o.ServerName != "app.example" {
		t.Errorf("options = %+v", o)
	}
	if o := (endpoint{}).options(); o.Trust != rc.TrustFleet || o.Attestation != rc.AttestationDeterministic || o.Context != nil {
		t.Errorf("options without a challenge = %+v", o)
	}
	// Production only, unless the call is for the test platform.
	if (endpoint{}).options().AcceptDevelopmentFleet || !(endpoint{devImages: true}).options().AcceptDevelopmentFleet {
		t.Error("the test platform's machines do not follow devImages")
	}
	// Every enclave runtime offers the hybrid post-quantum group, so the CLI
	// requires it.
	if o.KeyExchange != rc.KeyExchangeRequireHybrid {
		t.Errorf("key exchange = %v, want require_hybrid", o.KeyExchange)
	}
}

// Anything missing that the check needs stops the read before a connection.
func TestManagerGetRefusesWithoutAFullPin(t *testing.T) {
	for name, mutate := range map[string]func(*ManagerParams){
		"no enclave id": func(p *ManagerParams) { p.EnclaveID = nil },
		"no MRTD":       func(p *ManagerParams) { p.Runtime.MRTD = nil },
		"short RTMR1":   func(p *ManagerParams) { p.Runtime.RTMR1 = p.Runtime.RTMR1[:10] },
		"no RTMR2":      func(p *ManagerParams) { p.Runtime.RTMR2 = nil },
		"no att token":  func(p *ManagerParams) { p.AttServerURL, p.AttServerTok = PrivasysAttServer, "" },
		"unsafe att server": func(p *ManagerParams) { p.AttServerURL = "http://as.example/verify" },
	} {
		p := validManagerParams()
		mutate(&p)
		p.Host = "192.0.2.1" // TEST-NET-1: never dialled
		if _, err := ManagerGet(context.Background(), p, &bytes.Buffer{}); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A server whose chain does not reach the Privasys fleet anchors (here an
// ordinary self-signed test certificate) is refused, and is sent nothing.
func TestManagerGetRefusesAForeignChain(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("logs"))
	}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p := validManagerParams()
	p.Host = host
	p.Port, _ = strconv.Atoi(port)
	var out bytes.Buffer
	if _, err := ManagerGet(context.Background(), p, &out); err == nil {
		t.Fatal("a foreign chain was accepted")
	}
	if n := requests.Load(); n != 0 || out.Len() != 0 {
		t.Errorf("%d requests reached the server, %d bytes written", n, out.Len())
	}
}
