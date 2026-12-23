package compat

import (
	"net"
	"testing"

	"github.com/xtls/xray-core/app/router"
)

func TestXboardFreshGeoIPNegativeUnion(t *testing.T) {
	groups := []*router.GeoIP{
		{CountryCode: "ONE", ReverseMatch: true, Cidr: []*router.CIDR{{Ip: []byte{192, 0, 2, 1}, Prefix: 32}}},
		{CountryCode: "TWO", ReverseMatch: true, Cidr: []*router.CIDR{{Ip: []byte{192, 0, 2, 2}, Prefix: 32}}},
	}
	m, err := router.BuildOptimizedGeoIPMatcher(FreshGeoIPs(groups)...)
	if err != nil {
		t.Fatal(err)
	}
	for n := byte(1); n <= 3; n++ {
		if m.Match(net.IPv4(192, 0, 2, n)) != (n == 3) {
			t.Fatalf("reverse rule lost its union for %d", n)
		}
	}
}
