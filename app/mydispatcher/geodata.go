package mydispatcher

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"sync"
	"sync/atomic"

	"xrayq/common/compat"
	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf"
)

// GeoConfig keeps the running JSON, not paths. A Geo update must not activate
// edits to unrelated config files or replace a live listener.
type GeoConfig struct {
	DNS, Route json.RawMessage
	Policies   compat.DialPolicies
	Filters    map[string]*compat.Exclusions
}
type geoKey struct{}

func WithGeo(ctx context.Context, cfg *GeoConfig) context.Context {
	return context.WithValue(ctx, geoKey{}, cfg)
}

type rules struct {
	router   routing.Router
	resolver *appdns.DNS
	policies compat.DialPolicies
	filters  map[string]*compat.Exclusions
	webhook  bool
}
type liveRules struct {
	mu         sync.Mutex
	current    atomic.Pointer[rules]
	dns, route json.RawMessage
}

// Xray stores the resolver both in features and the system dialer. Keep
// those references stable, including for lookups made outside PickRoute.
type liveDNS struct{ g *liveRules }

func (l liveDNS) Type() any    { return dns.ClientType() }
func (l liveDNS) Start() error { return nil }
func (l liveDNS) Close() error { return nil }
func (l liveDNS) IsOwnLink(ctx context.Context) bool {
	return l.g.current.Load().resolver.IsOwnLink(ctx)
}
func (l liveDNS) LookupIP(domain string, opt dns.IPOption) ([]net.IP, uint32, error) {
	return l.g.current.Load().resolver.LookupIP(domain, opt)
}

type liveRouter struct {
	routing.DefaultRouter
	g *liveRules
}

func (r liveRouter) PickRoute(ctx routing.Context) (routing.Route, error) {
	return r.g.current.Load().router.PickRoute(ctx)
}
func (r liveRouter) ListRule() []routing.Route { return r.g.current.Load().router.ListRule() }
func (r liveRouter) Close() error {
	if s := r.g.current.Load(); s != nil {
		return errors.Join(s.router.Close(), s.resolver.Close())
	}
	return nil
}

// Register stable features before the core wires the dispatcher. Build DNS
// once the dispatcher is available, before any inbound handlers are started.
func (d *DefaultDispatcher) registerGeo(ctx context.Context, cfg *GeoConfig) error {
	g := &d.geo
	g.dns, g.route = cfg.DNS, cfg.Route
	server := core.MustFromContext(ctx)
	if err := server.AddFeature(liveDNS{g}); err != nil {
		return err
	}
	if err := server.AddFeature(liveRouter{g: g}); err != nil {
		return err
	}
	return core.RequireFeatures(ctx, func(_ routing.Dispatcher) error {
		s := &rules{policies: cfg.Policies, filters: cfg.Filters}
		cfg.Policies, cfg.Filters = nil, nil
		if err := d.buildGeo(s); err != nil {
			return err
		}
		g.current.Store(s)
		return nil
	})
}

func (d *DefaultDispatcher) buildGeo(s *rules) error {
	var dc conf.DNSConfig
	var rc conf.RouterConfig
	if len(d.geo.dns) > 0 {
		if err := json.Unmarshal(d.geo.dns, &dc); err != nil {
			return err
		}
	}
	if len(d.geo.route) > 0 {
		if err := json.Unmarshal(d.geo.route, &rc); err != nil {
			return err
		}
	}
	dnsConfig, err := dc.Build()
	if err != nil {
		return err
	}
	config, err := rc.Build()
	if err != nil {
		return err
	}
	for _, server := range dnsConfig.NameServer {
		server.ExpectedGeoip = compat.FreshGeoIPs(server.ExpectedGeoip)
		server.UnexpectedGeoip = compat.FreshGeoIPs(server.UnexpectedGeoip)
	}
	for _, rule := range config.Rule {
		rule.Geoip = compat.FreshGeoIPs(rule.Geoip)
		rule.SourceGeoip = compat.FreshGeoIPs(rule.SourceGeoip)
		rule.LocalGeoip = compat.FreshGeoIPs(rule.LocalGeoip)
		s.webhook = s.webhook || rule.GetWebhook() != nil
	}
	resolver, err := appdns.New(d.lifetime, dnsConfig)
	if err != nil {
		return err
	}
	r := new(router.Router)
	if err = r.Init(d.lifetime, config, resolver, d.ohm, d); err != nil {
		resolver.Close()
		return err
	}
	s.router, s.resolver = r, resolver
	return nil
}

// Serialize with panel inbound replacement. No traffic path takes this lock.
func (d *DefaultDispatcher) SetFilter(tag string, build func() (*compat.Exclusions, error)) error {
	g := &d.geo
	g.mu.Lock()
	defer g.mu.Unlock()
	var f *compat.Exclusions
	if build != nil {
		var err error
		f, err = build()
		if err != nil {
			return err
		}
	}
	next := *g.current.Load()
	if f == nil && next.filters[tag] == nil {
		return nil
	}
	next.filters = maps.Clone(next.filters)
	if next.filters == nil {
		next.filters = make(map[string]*compat.Exclusions)
	}
	if f == nil {
		delete(next.filters, tag)
	} else {
		next.filters[tag] = f
	}
	g.current.Store(&next)
	return nil
}

// prepare is side-effect free for the running generation. The caller verifies
// the file pair again just before publication.
func (d *DefaultDispatcher) ReloadGeo(verify func() error) (err error) {
	g := &d.geo
	g.mu.Lock()
	defer g.mu.Unlock()
	defer func() {
		if recover() != nil {
			err = errors.New("Geo rules rejected by core")
		}
	}()
	old := g.current.Load()
	if old == nil || old.resolver == nil {
		return errors.New("Geo reload unavailable")
	}
	// Webhook workers cannot be closed while another request still calls Fire.
	if old.webhook || platform.NewEnvFlag(platform.MphCachePath).GetValue(func() string { return "" }) != "" {
		return errors.New("external matcher cache or routing webhook requires restart")
	}
	next := &rules{filters: make(map[string]*compat.Exclusions, len(old.filters))}
	next.policies, err = old.policies.RefreshGeo()
	if err != nil {
		return err
	}
	for tag, f := range old.filters {
		next.filters[tag], err = f.RefreshGeo()
		if err != nil {
			return err
		}
	}
	if err = d.buildGeo(next); err != nil {
		return err
	}
	if err = verify(); err != nil {
		next.router.Close()
		next.resolver.Close()
		return err
	}
	// Old references drain naturally. Without webhooks both Close methods in
	// the pinned core are no-ops. Keep controller and transport lifetimes intact.
	g.current.Store(next)
	return nil
}
