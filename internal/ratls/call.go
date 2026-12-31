// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package ratls

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// CallParams configures a direct app call.
type CallParams struct {
	Host       string // enclave gateway FQDN
	ServerName string // SNI + Host header (the workload hostname)
	AppName    string // wasm app name (connect_call.app)
	AppType    string // "container" or "wasm"
	Function   string
	Path       string // container endpoint path (default "/"+Function)
	Method     string // container HTTP method (default POST; see CallMethod)
	Body       []byte // raw JSON request body (may be nil)
	AppToken   string // user JWT presented as app_auth / Bearer
	// Headers are extra request headers for a container call (an app's own
	// protocol headers, e.g. X-Privasys-Reproducibility: strict). Ignored for
	// wasm, whose connect_call carries no headers.
	Headers      map[string][]string
	Challenge    []byte // non-empty selects challenge mode (evidence bound to the connection)
	AttServerURL string // required: the quote is always verified remotely (quoteVerification)
	AttServerTok string // required with the Privasys server, sent to no other
	// Pin is required: the host's recorded measurements, the app id and the
	// running version's code hash the serving leaf must carry (PinFor).
	Pin *AppPin
	// DevImages accepts the test platform: its machines' certificates and a
	// dev image (OID 1.2 "dev"). Set only for the test
	// platform (see checkImageProfile).
	DevImages bool
	// Warn, when set, is told about the verified app before the request is
	// sent: today, that its certificate says it is a development build
	// (OID 5.4.11). The call goes ahead; a development build may run on any
	// platform.
	Warn func(string)
}

// DevBuildWarning is what a direct call says of an app whose certificate
// carries OID 5.4.11.
const DevBuildWarning = "this app says it is a development build (OID 5.4.11): not production"

// ErrNoQuoteVerification refuses a call that could not verify the enclave's
// quote with the attestation server: the request carries the caller's token,
// and a local check alone does not prove the quote's signature or TCB.
var ErrNoQuoteVerification = Refused("no attestation-server token, so the enclave's quote cannot be verified; nothing was sent (check `privasys auth status`)")

// Call verifies the enclave and, only if every check passes, sends the
// request directly to the app; the control plane is never in the data path.
// The checks: the chain reaches the Privasys fleet anchors, the quote is
// verified by the attestation server and bound to the connection, and the
// leaf matches the pin (host measurements, app id, code hash). Container
// responses (incl. chunked/SSE) stream to out; the response status is returned.
func Call(ctx context.Context, p CallParams, out io.Writer) (int, error) {
	qv, err := QuoteVerification(p.AttServerURL, p.AttServerTok)
	if err != nil {
		return 0, err
	}
	if err := p.Pin.valid(); err != nil {
		return 0, Refused("the app cannot be pinned, so nothing was sent: %w", err)
	}
	// Verify the enclave BEFORE sending any application data (RA-TLS v2: the
	// evidence was obtained after the handshake; this checks it).
	client, err := connectVerified(endpoint{host: p.Host, serverName: p.ServerName, challenge: p.Challenge, timeout: 60 * time.Second, devImages: p.DevImages},
		withImages(p.Pin.policy(qv), p.DevImages))
	if err != nil {
		return 0, err
	}
	defer client.Close()
	if p.Warn != nil && DevBuild(client.InspectCert().CustomOids) {
		p.Warn(DevBuildWarning)
	}

	if p.AppType == "container" {
		path := p.Path
		if path == "" {
			path = "/" + p.Function
		}
		hdr := http.Header{}
		for k, vs := range p.Headers {
			for _, v := range vs {
				hdr.Add(k, v)
			}
		}
		if p.AppToken != "" {
			hdr.Set("Authorization", "Bearer "+p.AppToken)
		}
		method := p.Method
		if method == "" {
			method = http.MethodPost
		}
		resp, err := client.HTTPDoHeader(method, path, p.ServerName, p.Body, hdr)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(out, resp.Body)
		return resp.StatusCode, nil
	}

	// WASM: connect_call needs no platform role (auth rides in app_auth).
	var parsed interface{} = map[string]interface{}{}
	if len(p.Body) > 0 {
		if err := json.Unmarshal(p.Body, &parsed); err != nil {
			return 0, fmt.Errorf("request body is not valid JSON: %w", err)
		}
	}
	connectCall := map[string]interface{}{"app": p.AppName, "function": p.Function, "body": parsed}
	if p.AppToken != "" {
		connectCall["app_auth"] = p.AppToken
	}
	payload, _ := json.Marshal(map[string]interface{}{"connect_call": connectCall})
	body, err := client.SendData(payload, "")
	if err != nil {
		return 0, err
	}
	_, _ = out.Write(body)
	return 200, nil
}

// ConfigureEndpoint is the path of the configure route a container app
// declares (ConfigureRoute), or "" when it declares none.
func ConfigureEndpoint(app map[string]interface{}) string {
	_, p := ConfigureRoute(app)
	return p
}

// ConfigureRoute is the configure route a container app declares in its
// manifest, its method and path, or two empty strings when it declares none.
// It is found the way the control plane finds the route it arms in the
// runtime (configAPIFromManifest), so the CLI and the runtime agree on which
// route is configure: the container_mcp.configure section's endpoint; else
// the endpoint of the first tool tagged role "config"; else the path of a
// container_mcp.config_api block. Only config_api names a method (POST when
// it names none); the other two are POST.
func ConfigureRoute(app map[string]interface{}) (method, path string) {
	mcp, _ := app["container_mcp"].(map[string]interface{})
	if cfg, ok := mcp["configure"].(map[string]interface{}); ok {
		if ep, _ := cfg["endpoint"].(string); ep != "" {
			return http.MethodPost, ep
		}
	}
	tools, _ := mcp["tools"].([]interface{})
	for _, t := range tools {
		tm, _ := t.(map[string]interface{})
		if role, _ := tm["role"].(string); role == "config" {
			if ep, _ := tm["endpoint"].(string); ep != "" {
				return http.MethodPost, ep
			}
		}
	}
	if api, ok := mcp["config_api"].(map[string]interface{}); ok {
		if p, _ := api["path"].(string); p != "" {
			m, _ := api["method"].(string)
			if m = strings.ToUpper(strings.TrimSpace(m)); m == "" {
				m = http.MethodPost
			}
			return m, p
		}
	}
	return "", ""
}

// configureGated reports whether a call with this method and path reaches the
// runtime's configure gate, as the runtime matches it (routeauth
// MethodMatches): any POST to the path, since a POST body can carry a method
// override the gate cannot read; else the declared method itself, HEAD
// counting as GET. An empty method is the call's default, POST.
func configureGated(app map[string]interface{}, method, path string) bool {
	want, ep := ConfigureRoute(app)
	if ep == "" || !samePath(path, ep) {
		return false
	}
	switch m := strings.ToUpper(strings.TrimSpace(method)); {
	case m == "" || m == http.MethodPost || m == want:
		return true
	default:
		return want == http.MethodGet && m == http.MethodHead
	}
}

// IsConfigureEndpoint reports whether path is the configure endpoint the app
// declares.
func IsConfigureEndpoint(app map[string]interface{}, path string) bool {
	ep := ConfigureEndpoint(app)
	return ep != "" && samePath(path, ep)
}

// PlatformTokenGated reports whether a direct call to a CONTAINER app's method
// and path is one the runtime itself verifies with the caller's platform
// token: the app's configure route (configureGated: a GET to a path declared
// for POST is not), or a tool route (any method of its path, as the runtime
// guards it) the manifest declares
// authenticated, owner or role(...), or prices with the caller paying. Only
// such a call carries the platform token by default; the runtime reads it and
// withholds it from the app. Any other call carries none, unless the caller
// names a credential (--auth, --token).
func PlatformTokenGated(app map[string]interface{}, method, path string) bool {
	if configureGated(app, method, path) {
		return true
	}
	mcp, _ := app["container_mcp"].(map[string]interface{})
	tools, _ := mcp["tools"].([]interface{})
	for _, t := range tools {
		tm, _ := t.(map[string]interface{})
		ep, _ := tm["endpoint"].(string)
		if ep == "" || !samePath(path, ep) {
			continue
		}
		xp, _ := tm["x-privasys"].(map[string]interface{})
		if xp == nil {
			xp, _ = tm["x_privasys"].(map[string]interface{})
		}
		policy, _ := xp["auth"].(string)
		policy = strings.ToLower(strings.TrimSpace(policy))
		if policy == "authenticated" || policy == "owner" || strings.HasPrefix(policy, "role") {
			return true
		}
		if price, ok := xp["price"].(map[string]interface{}); ok {
			if payer, _ := price["payer"].(string); payer == "" || strings.EqualFold(payer, "caller") {
				return true
			}
		}
	}
	return false
}

// CallMethod is the HTTP method of a container call. With no method given it
// is POST, as it always was, except to the app's configure endpoint with no
// body: that POSTs an empty configuration, which an app may take as "reset my
// settings" (four dev connectors lost theirs to a call meant as a read), so it
// is refused and the caller must say which one it means.
func CallMethod(method string, body []byte, path, configurePath string) (string, error) {
	m := strings.ToUpper(strings.TrimSpace(method))
	switch m {
	case "":
		if len(body) == 0 && configurePath != "" && samePath(path, configurePath) {
			return "", fmt.Errorf("%s is the app's configure endpoint, and a call to it with no data POSTs an empty configuration, "+
				"which can reset the app's settings; set the method to GET to read it, give data to write it, "+
				"or set the method to POST to send an empty body on purpose", path)
		}
		return http.MethodPost, nil
	case http.MethodGet, http.MethodHead:
		if len(body) > 0 {
			return "", fmt.Errorf("a %s carries no body; drop the data or use another method", m)
		}
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return "", fmt.Errorf("method %q is not one of GET, HEAD, POST, PUT, PATCH, DELETE", method)
	}
	return m, nil
}

// samePath compares two endpoint paths, ignoring a query and a trailing slash.
func samePath(a, b string) bool {
	norm := func(s string) string {
		s, _, _ = strings.Cut(strings.TrimSpace(s), "?")
		if !strings.HasPrefix(s, "/") {
			s = "/" + s
		}
		if len(s) > 1 {
			s = strings.TrimRight(s, "/")
		}
		return s
	}
	return norm(a) == norm(b)
}
