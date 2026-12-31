package cmd

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestClaimIDFrom(t *testing.T) {
	list := map[string]interface{}{"domains": []interface{}{
		map[string]interface{}{"id": "a1", "hostname": "one.example.com"},
		map[string]interface{}{"id": "b2", "hostname": "two.example.com"},
	}}
	if id, err := claimIDFrom(list, "Two.Example.com"); err != nil || id != "b2" {
		t.Fatalf("claimIDFrom = %q, %v", id, err)
	}
	if _, err := claimIDFrom(list, "three.example.com"); err == nil {
		t.Fatal("an unclaimed host must be an error")
	}
	if normaliseDomainArg(" Shop.Example.com. ") != "shop.example.com" {
		t.Fatal("hostnames are lower-cased and lose a trailing dot")
	}
}

// A claimed name is pointed at the platform with A records, never a CNAME:
// a CAA record cannot sit beside one.
func TestAddressRecords(t *testing.T) {
	lookup := func(addrs ...string) hostLookup {
		return func(_ context.Context, host string) ([]string, error) {
			if host != "gw.example.net" {
				t.Errorf("looked up %q", host)
			}
			if len(addrs) == 0 {
				return nil, errors.New("no such host")
			}
			return addrs, nil
		}
	}
	unknown := []string{"app.example.com.  A  <the address of gw.example.net>"}
	for _, tc := range []struct {
		gateway string
		lookup  hostLookup
		want    []string
	}{
		{"gw.example.net", lookup("192.0.2.7", "198.51.100.9"), []string{"app.example.com.  A  192.0.2.7", "app.example.com.  A  198.51.100.9"}},
		{"gw.example.net", lookup(), unknown},
		{"", lookup(), nil},
		// What the user's own network made up never goes into public DNS.
		{"gw.example.net", lookup("192.0.2.7", "2001:db8:64::c000:207", "10.1.2.3"), []string{"app.example.com.  A  192.0.2.7"}},
		{"gw.example.net", lookup("64:ff9b::c000:207"), unknown},     // NAT64
		{"gw.example.net", lookup("64:ff9b:1::c000:207"), unknown},   // local-use NAT64
		{"gw.example.net", lookup("2001:db8:64::c000:207"), unknown}, // NAT64 with the network's own prefix
		{"gw.example.net", lookup("::ffff:192.0.2.7"), unknown},
		{"gw.example.net", lookup("10.1.2.3"), unknown},
		{"gw.example.net", lookup("172.16.0.1"), unknown},
		{"gw.example.net", lookup("192.168.1.1"), unknown},
		{"gw.example.net", lookup("100.64.0.1"), unknown},
		{"gw.example.net", lookup("127.0.0.1"), unknown},
		{"gw.example.net", lookup("169.254.1.1"), unknown},
		{"gw.example.net", lookup("0.0.0.0"), unknown},
		{"gw.example.net", lookup("fd00::1", "::1", "fe80::1%eth0", "::", "not an address"), unknown},
	} {
		if got := addressRecords(context.Background(), tc.lookup, "app.example.com", tc.gateway); !slices.Equal(got, tc.want) {
			t.Errorf("%q: %q, want %q", tc.gateway, got, tc.want)
		}
	}
	claim := func(dns map[string]interface{}) map[string]interface{} { return map[string]interface{}{"dns": dns} }
	if h := gatewayHost(claim(map[string]interface{}{"a_target": "a.example.net", "cname_target": "c.example.net"})); h != "a.example.net" {
		t.Errorf("gateway %q", h)
	}
	if h := gatewayHost(claim(map[string]interface{}{"cname_target": "c.example.net"})); h != "c.example.net" {
		t.Errorf("gateway of an older control plane %q", h)
	}
}

func TestShowDomainsNamesTheRecordsStillMissing(t *testing.T) {
	var b bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&b)
	cmd.SetContext(context.Background())
	dns := map[string]interface{}{"a_target": "gw.example.net"}
	out := map[string]interface{}{"platform_host": "app.apps.privasys.org", "domains": []interface{}{
		map[string]interface{}{"hostname": "new.example.com", "status": "live", "mode": "alias", "dns": dns, "direct": map[string]interface{}{"caa_record": "new.example.com. CAA 0 issue x"}},
		map[string]interface{}{"hostname": "old.example.com", "status": "live", "mode": "direct", "dns": dns},
	}}
	err := showDomains(cmd, &Env{Format: "table"}, out, func(context.Context, string) ([]string, error) { return []string{"192.0.2.7"}, nil })
	if err != nil {
		t.Fatal(err)
	}
	got := b.String()
	for _, want := range []string{"new.example.com. CAA 0 issue x", caaScopeNote, "new.example.com.  A  192.0.2.7"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "old.example.com.  A") || strings.Contains(got, "CNAME") {
		t.Errorf("a served name needs no record:\n%s", got)
	}
	if domainModeLabel("alias") != "not served yet" || domainModeLabel("direct-pending") != "direct-pending" {
		t.Error("mode labels")
	}
}

func TestDomainsModeIsDirectOnly(t *testing.T) {
	for _, mode := range []string{"alias", "gateway"} {
		cmd := newAppsDomainsModeCmd()
		cmd.SetArgs([]string{"app", "app.example.com", mode})
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "direct") {
			t.Errorf("%s: err = %v", mode, err)
		}
	}
}
