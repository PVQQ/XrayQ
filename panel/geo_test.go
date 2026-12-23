package panel

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/features/dns"
	"google.golang.org/protobuf/proto"
)

// A plain loopback tunnel exercises actual dispatch, DNS and outbound policy
// without a public resolver, credentials, or a running panel.
func TestXboardGeoLive(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	write := func(name string, b []byte) string {
		t.Helper()
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, b, 0600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	dat := func(name string, msg proto.Message) {
		t.Helper()
		b, err := proto.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		write(name, b)
	}
	pair := func(ip, final byte, domain string) {
		dat("geoip.dat", &router.GeoIPList{Entry: []*router.GeoIP{
			{CountryCode: "TEST", Cidr: []*router.CIDR{{Ip: []byte{127, 0, 0, ip}, Prefix: 32}}},
			{CountryCode: "LAST", Cidr: []*router.CIDR{{Ip: []byte{127, 0, 0, final}, Prefix: 32}}},
		}})
		dat("geosite.dat", &router.GeoSiteList{Entry: []*router.GeoSite{
			{CountryCode: "TEST", Domain: []*router.Domain{{Type: router.Domain_Full, Value: domain}}},
		}})
	}
	listen := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	origin := listen()
	defer origin.Close()
	go func() {
		for {
			c, err := origin.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	temp := listen()
	addr := temp.Addr().String()
	port := temp.Addr().(*net.TCPAddr).Port
	temp.Close()
	pair(2, 2, "alpha.example")
	cfg := &Config{
		InboundConfigPath:  write("in.json", []byte(fmt.Sprintf(`[{"tag":"in","listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1","network":"tcp","port":%d}}]`, port, origin.Addr().(*net.TCPAddr).Port))),
		OutboundConfigPath: write("out.json", []byte(`[{"tag":"ok","protocol":"freedom","settings":{"finalRules":[{"action":"block","ip":["geoip:last"]}]}},{"tag":"drop","protocol":"blackhole","settings":{}}]`)),
		RouteConfigPath:    write("route.json", []byte(`{"rules":[{"ip":["geoip:test"],"outboundTag":"drop"},{"domain":["geosite:test"],"outboundTag":"drop"},{"network":"tcp","outboundTag":"ok"}]}`)),
		DnsConfigPath:      write("dns.json", []byte(`{"hosts":{"geosite:test":"192.0.2.7"},"servers":["localhost"]}`)),
	}
	p := New(cfg)
	p.Start()
	defer p.Close()
	server := p.Server
	dnsClient := server.GetFeature(dns.ClientType()).(dns.Client)
	checkDNS := func(domain string) {
		t.Helper()
		ips, _, err := dnsClient.LookupIP(domain, dns.IPOption{IPv4Enable: true})
		if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.7" {
			t.Fatal(domain, ips, err)
		}
	}
	checkDNS("alpha.example")
	open := func() net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	ping := func(c net.Conn) error {
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte("geo")); err != nil {
			return err
		}
		var b [3]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return err
		}
		if string(b[:]) != "geo" {
			return errors.New("incorrect echo")
		}
		return nil
	}
	expect := func(ok bool) {
		t.Helper()
		c := open()
		defer c.Close()
		if err := ping(c); (err == nil) != ok || os.IsTimeout(err) {
			t.Fatalf("allow=%t: %v", ok, err)
		}
	}
	held := open()
	defer held.Close()
	if err := ping(held); err != nil {
		t.Fatal(err)
	}
	activate := func() {
		t.Helper()
		if err := p.ReloadGeo(func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		if p.Server != server {
			t.Fatal("core replaced")
		}
		if err := ping(held); err != nil {
			t.Fatal("existing connection lost", err)
		}
	}
	pair(1, 2, "beta.example")
	expect(true)
	if p.ReloadGeo(func() error { return errors.New("pair changed") }) == nil {
		t.Fatal("unverified pair")
	}
	expect(true)
	activate()
	expect(false)
	checkDNS("beta.example")
	pair(2, 1, "alpha.example")
	activate()
	expect(false)
	write("geosite.dat", []byte("bad"))
	if p.ReloadGeo(func() error { return nil }) == nil {
		t.Fatal("invalid GeoSite accepted")
	}
	expect(false)
	pair(2, 2, "alpha.example")
	activate()
	expect(true)
	// Rebuild under concurrent readers. On-disk changes to route.json must
	// not be applied by a Geo-only update.
	write("route.json", []byte("unrelated edit"))
	var wg sync.WaitGroup
	for range 4 {
		c := open()
		wg.Go(func() {
			defer c.Close()
			for range 20 {
				if err := ping(c); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	for range 3 {
		activate()
		expect(true)
	}
	wg.Wait()
}
