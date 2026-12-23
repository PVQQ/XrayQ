package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xrayq/common/compat"
)

func TestXboardSourceReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.json")
	raw := `[
		{"tag":"default","protocol":"freedom","sendThroughPool":{
		    "ipv4":["192.0.2.1"],"ipv6":["2001:db8::1","2001:db8::2","2001:db8::3"],"intervalMinutes":30}},
		{"tag":"single","protocol":"freedom","sendThrough":"192.0.2.1"},
		{"tag":"untouched","protocol":"freedom"},
		{"tag":"system","protocol":"freedom","sendThrough":"0.0.0.0"}
	]`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	out, p, err := compat.LoadOutbounds(path)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	list := func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.0.2.1")}, &net.IPNet{IP: net.ParseIP("2001:db8::2")}, &net.IPNet{IP: net.ParseIP("10.0.0.200")}}, nil
	}
	plans := p.SourcePlans(out, time.Unix(1799, 0))
	if len(plans) != 3 {
		t.Fatal(plans)
	}
	if err := checkSources(&b, plans, list); err == nil {
		t.Fatal("missing addresses accepted")
	}
	for _, want := range []string{`"default" IPv4 | scheduled: 192.0.2.1 | first local: 192.0.2.1 | fixed`,
		`"default" IPv6 | scheduled: 2001:db8::1 | first local: 2001:db8::2 | next: 2001:db8::2 at 1970-01-01T00:30:00Z`,
		"missing: 2001:db8::1", "missing: 2001:db8::3", `"single" IPv4`} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("missing %s in %s", want, b.String())
		}
	}
	for _, bad := range []string{"10.0.0.200", "untouched", "system"} {
		if strings.Contains(b.String(), bad) {
			t.Fatalf("unrelated source in %s", b.String())
		}
	}
	b.Reset()
	if err := checkSources(&b, plans, func() ([]net.Addr, error) { return nil, nil }); err == nil || strings.Count(b.String(), "first local: none") != 3 {
		t.Fatal("empty interface set")
	}
	if err := checkSources(&b, plans, func() ([]net.Addr, error) { return nil, errors.New("test") }); err == nil {
		t.Fatal("interface failure ignored")
	}
}

func TestXboardSourceCheckOptIn(t *testing.T) {
	t.Setenv("XRAY_LOCATION_ASSET", "")
	t.Setenv("XRAY_LOCATION_CONFIG", "")
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yml")
	out := filepath.Join(dir, "out.json")
	cfg := fmt.Sprintf(`OutboundConfigPath: %q
Nodes:
  - PanelType: Xboard
    ApiConfig:
      ApiHost: https://panel.invalid
      ApiKey: not-a-real-secret
      NodeID: 1
      NodeType: Vless
    ControllerConfig: {}
`, out)
	if err := os.WriteFile(file, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		value  string
		expect bool
	}{
		{`"sendThrough":"127.0.0.1"`, true},
		{`"sendThroughPool":{"ipv4":["127.0.0.1"],"intervalMinutes":30}`, true},
		{`"sendThroughPool":{"ipv4":["127.0.0.1","192.0.2.201"],"intervalMinutes":30}`, false},
	} {
		if err := os.WriteFile(out, []byte(`[{"protocol":"freedom","tag":"demo",`+tc.value+`}]`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := checkFile(file, "", nil); err != nil {
			t.Fatalf("offline check: %v", err)
		}
		var report bytes.Buffer
		err := checkFile(file, "", &report)
		if (err == nil) != tc.expect || strings.Contains(report.String(), "not-a-real-secret") || !strings.Contains(report.String(), "first local: 127.0.0.1") {
			t.Fatalf("check: %v, %s", err, &report)
		}
	}

	// A failed preflight must not produce a misleading source report.
	if err := os.WriteFile(file, []byte(cfg+"RouteConfigPath: "+filepath.Join(dir, "missing.json")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var report bytes.Buffer
	if err := checkFile(file, "", &report); err == nil || report.Len() != 0 {
		t.Fatal("source report ran despite a failed preflight")
	}
}

// A clock change can skip an address, so the next one is not always the
// neighbour of the current one.
func TestXboardSourceReportFollowing(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")}
	plans := []compat.SourcePlan{{Tag: "a", Addresses: ips, Next: time.Unix(1800, 0).UTC(), Following: 2}}
	var b bytes.Buffer
	checkSources(&b, plans, func() ([]net.Addr, error) { return nil, nil })
	if !strings.Contains(b.String(), "next: 192.0.2.3 at 1970-01-01T00:30:00Z") {
		t.Fatal(b.String())
	}
}
