// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package pqtls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// testPKI is one CA and a leaf for every test name.
type testPKI struct {
	pool *x509.CertPool
	cert tls.Certificate
}

func newPKI(t *testing.T, names ...string) testPKI {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return testPKI{pool: pool, cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}}
}

// server answers "ok" over TLS 1.3; classical servers offer X25519 alone.
func server(t *testing.T, pki testPKI, classical bool, h http.Handler) string {
	t.Helper()
	if h == nil {
		h = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	}
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pki.cert}}
	if classical {
		s.TLS.CurvePreferences = []tls.CurveID{tls.X25519}
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

// routes maps test host names to local addresses.
type routes map[string]string

func (r routes) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(addr)
	if a, ok := r[host]; ok {
		addr = a
	}
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

// listed makes host required for the test's duration.
func listed(t *testing.T, hosts ...string) {
	t.Helper()
	for _, h := range hosts {
		if err := RequireURL("https://" + h); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		mu.Lock()
		for _, h := range hosts {
			delete(required, h)
		}
		mu.Unlock()
	})
}

func base(pki testPKI, r routes) *http.Transport {
	return &http.Transport{DialContext: r.dial, TLSClientConfig: &tls.Config{RootCAs: pki.pool}}
}

func get(c *http.Client, u string) error {
	resp, err := c.Get(u)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Direct connections: a listed host must negotiate the hybrid group; an
// unlisted one may be classical.
func TestListedHostsRequireTheHybridGroup(t *testing.T) {
	pki := newPKI(t, "pq.test", "classic.test", "third.test")
	r := routes{
		"pq.test":      server(t, pki, false, nil),
		"classic.test": server(t, pki, true, nil),
		"third.test":   server(t, pki, true, nil),
	}
	listed(t, "pq.test", "classic.test")
	c := &http.Client{Transport: New(base(pki, r))}

	if err := get(c, "https://pq.test/"); err != nil {
		t.Fatalf("listed hybrid host: %v", err)
	}
	err := get(c, "https://classic.test/")
	if !errors.Is(err, ErrClassical) {
		t.Fatalf("listed classical host: want ErrClassical, got %v", err)
	}
	if !strings.Contains(err.Error(), "TLS-intercepting proxy") {
		t.Fatalf("the refusal does not name the usual cause: %v", err)
	}
	if err := get(c, "https://third.test/"); err != nil {
		t.Fatalf("an unlisted classical host was refused: %v", err)
	}
}

// connectProxy tunnels CONNECT requests, mapping names through r.
func connectProxy(t *testing.T, r routes) *url.URL {
	t.Helper()
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		up, err := r.dial(req.Context(), "tcp", req.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		// Hijack first, then answer on the raw connection and flush, so the
		// 200 is on the wire before any tunnelled byte.
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			up.Close()
			return
		}
		if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || rw.Flush() != nil {
			conn.Close()
			up.Close()
			return
		}
		// Bytes the server already read past the request go up first.
		go func() { io.Copy(up, rw.Reader); up.Close() }()
		go func() { io.Copy(conn, up); conn.Close() }()
	}))
	t.Cleanup(p.Close)
	u, _ := url.Parse(p.URL)
	return u
}

// Through an HTTP proxy, Go's transport does the TLS itself with its TLS
// configuration: the requirement holds there too.
func TestTheRequirementHoldsThroughAProxy(t *testing.T) {
	pki := newPKI(t, "pq.test", "classic.test", "third.test")
	r := routes{
		"pq.test":      server(t, pki, false, nil),
		"classic.test": server(t, pki, true, nil),
		"third.test":   server(t, pki, true, nil),
	}
	listed(t, "pq.test", "classic.test")
	b := &http.Transport{Proxy: http.ProxyURL(connectProxy(t, r)), TLSClientConfig: &tls.Config{RootCAs: pki.pool}}
	c := &http.Client{Transport: New(b)}

	if err := get(c, "https://pq.test/"); err != nil {
		t.Fatalf("listed hybrid host through the proxy: %v", err)
	}
	if err := get(c, "https://classic.test/"); !errors.Is(err, ErrClassical) {
		t.Fatalf("listed classical host through the proxy: want ErrClassical, got %v", err)
	}
	if err := get(c, "https://third.test/"); err != nil {
		t.Fatalf("an unlisted classical host through the proxy was refused: %v", err)
	}
}

// A redirect is judged by the host of the connection it leads to, in both
// directions.
func TestARedirectIsJudgedPerConnection(t *testing.T) {
	pki := newPKI(t, "pq.test", "classic.test", "third.test")
	r := routes{"classic.test": server(t, pki, true, nil)}
	r["third.test"] = server(t, pki, true, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/done" {
			io.WriteString(w, "ok")
			return
		}
		http.Redirect(w, req, "https://classic.test/", http.StatusFound)
	}))
	r["pq.test"] = server(t, pki, false, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/away" {
			http.Redirect(w, req, "https://third.test/done", http.StatusFound)
			return
		}
		io.WriteString(w, "ok")
	}))
	listed(t, "pq.test", "classic.test")
	c := &http.Client{Transport: New(base(pki, r))}

	// Unlisted to listed: the listed host's classical connection is refused.
	if err := get(c, "https://third.test/"); !errors.Is(err, ErrClassical) {
		t.Fatalf("a redirect to a listed classical host: want ErrClassical, got %v", err)
	}
	// Listed to unlisted: the unlisted host may be classical.
	if err := get(c, "https://pq.test/away"); err != nil {
		t.Fatalf("a redirect from a listed host to an unlisted classical one was refused: %v", err)
	}
}

// A library's http.Client with no transport of its own goes through the
// default transport, so wrapping it covers the library too: this is how
// ra-tls-clients reaches the attestation server.
func TestAClientWithNoTransportGoesThroughTheWrapper(t *testing.T) {
	pki := newPKI(t, "classic.test")
	r := routes{"classic.test": server(t, pki, true, nil)}
	listed(t, "classic.test")
	saved := http.DefaultTransport
	http.DefaultTransport = New(base(pki, r))
	t.Cleanup(func() { http.DefaultTransport = saved })

	lib := &http.Client{Timeout: 10 * time.Second} // Transport nil
	if err := get(lib, "https://classic.test/"); !errors.Is(err, ErrClassical) {
		t.Fatalf("want ErrClassical through the default transport, got %v", err)
	}
}

// The fixed list holds the control plane, the identity provider and the
// attestation server, and nothing under privasys.org by suffix.
func TestTheFixedList(t *testing.T) {
	for _, h := range []string{"api.developer.privasys.org", "api.developer.test.privasys.org", "privasys.id", "as.privasys.org", "AS.privasys.org.", "as.privasys.org:443"} {
		if !Required(h) {
			t.Errorf("%s is not required", h)
		}
	}
	for _, h := range []string{"docs.privasys.org", "www.privasys.org", "privasys.org", "github.com", "evil-privasys.id"} {
		if Required(h) {
			t.Errorf("%s is required", h)
		}
	}
}

// A listed host is never reached over plain http: not directly, and not by
// a redirect from https.
func TestPlainHTTPToAListedHostIsRefused(t *testing.T) {
	pki := newPKI(t, "pq.test")
	r := routes{"pq.test": server(t, pki, false, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "http://pq.test/plain", http.StatusFound)
	}))}
	listed(t, "pq.test")
	c := &http.Client{Transport: New(base(pki, r))}

	if err := get(c, "http://pq.test/"); !errors.Is(err, ErrClassical) {
		t.Fatalf("plain http to a listed host: want ErrClassical, got %v", err)
	}
	if err := get(c, "https://pq.test/"); !errors.Is(err, ErrClassical) || !strings.Contains(err.Error(), "over http") {
		t.Fatalf("a redirect to plain http on a listed host: want ErrClassical, got %v", err)
	}
}

// A configured endpoint or issuer must be https; plain http only on a
// loopback address, which is not listed.
func TestRequireURLWantsHTTPS(t *testing.T) {
	t.Cleanup(func() {
		mu.Lock()
		delete(required, "cp.example")
		mu.Unlock()
	})
	if err := RequireURL("http://cp.example"); err == nil {
		t.Fatal("plain http to a remote endpoint was accepted")
	}
	if Required("cp.example") {
		t.Fatal("a refused endpoint was listed")
	}
	if err := RequireURL("http://127.0.0.1:8080"); err != nil || Required("127.0.0.1") {
		t.Fatalf("loopback http: err %v, listed %v", err, Required("127.0.0.1"))
	}
	if err := RequireURL("https://cp.example/api"); err != nil || !Required("cp.example") {
		t.Fatalf("https endpoint: err %v, listed %v", err, Required("cp.example"))
	}
	if err := RequireURL(""); err != nil {
		t.Fatalf("an empty issuer: %v", err)
	}
}
