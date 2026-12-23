package mydispatcher

import (
	"context"
	"testing"

	"xrayq/common/compat"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type detectedDomain struct{ proto, host string }

func (s detectedDomain) Protocol() string { return s.proto }
func (s detectedDomain) Domain() string   { return s.host }

func TestXboardDomainSelection(t *testing.T) {
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "test"})
	var dispatcher DefaultDispatcher
	filter, err := compat.NewExclusions([]string{"full:skip.example.org"}, []string{"192.0.2.99"})
	if err != nil {
		t.Fatal(err)
	}
	g := &rules{filters: map[string]*compat.Exclusions{"test": filter}}
	web := []string{"http", "tls"}
	for _, tc := range []struct {
		protocol  string
		protocols []string
		host      string
		ip        string
		want      bool
	}{
		{"http1", web, "img.example.org", "192.0.2.10", true},
		{"tls", web, "img.example.org", "192.0.2.10", true},
		{"tls", web, "", "192.0.2.10", false},
		{"http1", []string{"tls"}, "img.example.org", "192.0.2.10", false},
		{"tls", []string{"http"}, "img.example.org", "192.0.2.10", false},
		{"fakedns", web, "img.example.org", "192.0.2.10", false},
		{"fakedns", []string{"fakedns"}, "img.example.org", "192.0.2.10", true},
		{"quic", web, "img.example.org", "192.0.2.10", false},
		{"quic", []string{"http", "tls", "quic"}, "img.example.org", "192.0.2.10", true},
		{"tls", web, "skip.example.org", "192.0.2.10", false},
		{"http1", web, "img.example.org", "192.0.2.99", false},
		{"tls", []string{}, "img.example.org", "192.0.2.10", false},
	} {
		req := session.SniffingRequest{Enabled: true, RouteOnly: true, OverrideDestinationForProtocol: tc.protocols}
		target := net.TCPDestination(net.ParseAddress(tc.ip), 443)
		if tc.protocol == "quic" {
			target.Network = net.Network_UDP
		}
		got := dispatcher.shouldOverride(g, ctx, detectedDomain{tc.protocol, tc.host}, req, target)
		if got != tc.want {
			t.Errorf("%+v: got %v", tc, got)
		}
	}
}
