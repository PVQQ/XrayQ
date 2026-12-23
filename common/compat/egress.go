package compat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/app/router"
	xerrors "github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
)

// Xray-core 26.3.27 predates freedom.finalRules. Apply the policy at the
// system dial boundary, after freedom overrides, socket options and DNS.
type DialPolicies map[string]policy
type rulesKey struct{}

func (r DialPolicies) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, rulesKey{}, r)
}

type rule struct {
	spec     []string
	allow    bool
	ips      router.GeoIPMatcher
	networks []xnet.Network
	ports    xnet.MemoryPortList
}

func parseRules(raw json.RawMessage) ([]rule, error) {
	var settings struct {
		FinalRules      []json.RawMessage
		SendThroughPool json.RawMessage
	}
	if err := json.Unmarshal(raw, &settings); err != nil {
		return nil, errors.New("invalid freedom settings")
	}
	if settings.SendThroughPool != nil {
		return nil, errors.New("sendThroughPool belongs next to settings, not inside it")
	}
	var result []rule
	for i, b := range settings.FinalRules {
		var spec struct {
			Action  string
			IP      conf.StringList
			Network conf.NetworkList
			Port    *conf.PortList
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if dec.Decode(&spec) != nil || (spec.Action != "allow" && spec.Action != "block") {
			return nil, fmt.Errorf("invalid finalRules[%d]: supported fields are action (allow/block), ip, network and port", i)
		}
		matcher, err := matchIPs(spec.IP)
		if err != nil {
			return nil, fmt.Errorf("invalid finalRules[%d] IP list", i)
		}
		r := rule{spec: spec.IP, allow: spec.Action == "allow", ips: matcher, networks: spec.Network.Build()}
		for _, n := range r.networks {
			if n != xnet.Network_TCP && n != xnet.Network_UDP {
				return nil, fmt.Errorf("invalid finalRules[%d] network", i)
			}
		}
		if spec.Port != nil {
			r.ports = xnet.PortListFromProto(spec.Port.Build())
			if len(r.ports) == 0 {
				return nil, fmt.Errorf("invalid finalRules[%d] port", i)
			}
		}
		result = append(result, r)
	}
	return result, nil
}

// Preserve the built-in private/special-address fallback even without
// geoip.dat, including mapped IPv4 addresses and local metadata endpoints.
var reserved = sync.OnceValue(func() router.GeoIPMatcher {
	m, err := matchIPs(strings.Fields(`
		0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12
		192.0.0.0/29 192.0.0.8/31 192.0.0.10/32 192.0.0.170/31 192.0.2.0/24 192.52.193.0/24
		192.88.99.2/32 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3
		::/127 64:ff9b::/96 64:ff9b:1::/48 100::/64 100:0:0:1::/64 2001::/32 2001:1::1/128
		2001:1::2/127 2001:2::/48 2001:3::/32 2001:20::/28 2001:30::/28 2001:db8::/32
		2002::/16 3fff::/20 5f00::/16 fc00::/7 fe80::/10 ff00::/8`))
	if err != nil {
		panic(err)
	}
	return m
})

type policy struct {
	pool                   *sourcePool
	rules                  []rule
	blockPrivate, blockAll bool
}

func forDial(ctx context.Context) policy {
	outs := session.OutboundsFromContext(ctx)
	if len(outs) == 0 {
		return policy{}
	}
	out := outs[len(outs)-1]
	if out == nil || out.Name != "freedom" {
		return policy{}
	}
	policies, _ := ctx.Value(rulesKey{}).(DialPolicies)
	p := policies[out.Tag]
	if in := session.InboundFromContext(ctx); in != nil {
		switch in.Name {
		case "vless-reverse":
			p.blockAll = true
		case "vless", "vmess", "trojan", "hysteria", "wireguard", "masque":
			p.blockPrivate = true
		default:
			p.blockPrivate = strings.HasPrefix(in.Name, "shadowsocks")
		}
	}
	return p
}

func (p policy) permits(n xnet.Network, ip net.IP, port xnet.Port) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if len(ip) != 4 && len(ip) != 16 {
		return false
	}
	for _, r := range p.rules {
		if (len(r.networks) == 0 || slices.Contains(r.networks, n)) &&
			(len(r.ports) == 0 || r.ports.Contains(port)) &&
			(r.ips == nil || r.ips.Match(ip)) {
			return r.allow
		}
	}
	return !p.blockAll && !(p.blockPrivate && reserved().Match(ip))
}

var errBlocked = errors.New("destination blocked by freedom final rules")

type guardedDialer struct{ *internet.DefaultSystemDialer }

func init() {
	internet.UseAlternativeSystemDialer(&guardedDialer{new(internet.DefaultSystemDialer)})
}

func (d *guardedDialer) Dial(ctx context.Context, src xnet.Address, dst xnet.Destination, opts *internet.SocketConfig) (net.Conn, error) {
	return d.dial(ctx, src, dst, opts, time.Now)
}

func (d *guardedDialer) dial(ctx context.Context, src xnet.Address, dst xnet.Destination, opts *internet.SocketConfig, now func() time.Time) (net.Conn, error) {
	p := forDial(ctx)
	if (!p.blockAll && !p.blockPrivate && len(p.rules) == 0 && p.pool == nil) || dst.Network == xnet.Network_UNIX {
		return d.DefaultSystemDialer.Dial(ctx, src, dst, opts)
	}
	var ips []net.IP
	if dst.Address.Family().IsDomain() {
		var err error
		ips, err = net.DefaultResolver.LookupIP(ctx, "ip", dst.Address.Domain())
		if err != nil {
			return nil, err
		}
	} else {
		ips = []net.IP{dst.Address.IP()}
	}
	var at time.Time
	if p.pool != nil {
		at = now()
	}
	last := errBlocked
	for _, ip := range ips {
		if !p.permits(dst.Network, ip, dst.Port) {
			continue
		}
		// Dial the exact approved address. Never resolve the name a second time.
		dst.Address = xnet.IPAddress(ip)
		conn, err := d.connect(ctx, src, dst, opts, p.pool, at)
		if err != nil {
			last = err
			continue
		}
		if packet, ok := conn.(*internet.PacketConnWrapper); ok {
			packet.PacketConn = &guardedPacket{packet.PacketConn, p}
		}
		return conn, nil
	}
	return nil, last
}

// Choose the source only after finalRules approved the concrete destination.
// An unconfigured family keeps its normal source. A missing address may only
// fall back to another address in the same pool, never an unbound socket.
func (d *guardedDialer) connect(ctx context.Context, src xnet.Address, dst xnet.Destination, opts *internet.SocketConfig, pool *sourcePool, at time.Time) (net.Conn, error) {
	if pool == nil {
		return d.DefaultSystemDialer.Dial(ctx, src, dst, opts)
	}
	addresses, start := pool.sources(dst.Address.Family().IsIPv4(), at)
	if len(addresses) == 0 {
		return d.DefaultSystemDialer.Dial(ctx, src, dst, opts)
	}
	for i := range addresses {
		selected := addresses[(start+i)%len(addresses)]
		conn, err := d.DefaultSystemDialer.Dial(ctx, selected, dst, opts)
		if err == nil {
			xerrors.LogDebug(ctx, "source pool bound ", conn.LocalAddr())
			return conn, nil
		}
		if !errors.Is(err, syscall.EADDRNOTAVAIL) {
			return conn, err
		}
	}
	return nil, fmt.Errorf("no configured source address available: %w", syscall.EADDRNOTAVAIL)
}

// Freedom can change destination between datagrams. Keep the outer
// PacketConnWrapper type intact for the core's packet reader and writer.
type guardedPacket struct {
	net.PacketConn
	policy
}

func (p *guardedPacket) allowed(addr net.Addr) bool {
	a, ok := addr.(*net.UDPAddr)
	return ok && a != nil && a.Port > 0 && a.Port <= 65535 && p.permits(xnet.Network_UDP, a.IP, xnet.Port(a.Port))
}

func (p *guardedPacket) WriteTo(b []byte, addr net.Addr) (int, error) {
	if !p.allowed(addr) {
		return 0, errBlocked
	}
	return p.PacketConn.WriteTo(b, addr)
}

func (p *guardedPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := p.PacketConn.ReadFrom(b)
		if err != nil || p.allowed(addr) {
			return n, addr, err
		}
	}
}
