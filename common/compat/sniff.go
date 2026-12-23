// Package compat keeps XrayQ policies that are absent from Xray-core 26.3.27.
package compat

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"
)

// Match against the actual destination before applying a sniffed domain.
// These matchers are compiled once per inbound, never on a traffic hot path.
type Exclusions struct {
	domainSpec, ipSpec []string
	domains            *router.DomainMatcher
	ips                router.GeoIPMatcher
}

func matchIPs(values []string) (router.GeoIPMatcher, error) {
	if len(values) == 0 {
		return nil, nil
	}
	groups, err := conf.ToCidrList(conf.StringList(values))
	if err != nil || len(groups) == 0 {
		return nil, errors.New("invalid IP list or unavailable GeoIP data")
	}
	return router.BuildOptimizedGeoIPMatcher(FreshGeoIPs(groups)...)
}

func NewExclusions(domains, ips []string) (*Exclusions, error) {
	ipMatcher, err := matchIPs(ips)
	if err != nil {
		return nil, err
	}
	e := &Exclusions{ips: ipMatcher, domainSpec: slices.Clone(domains), ipSpec: slices.Clone(ips)}
	if len(domains) > 0 {
		// Use this core's router parser so domain:, full:, regexp:, geosite:
		// and unprefixed substring rules retain their normal semantics.
		for _, d := range domains {
			if strings.TrimSpace(d) == "" {
				return nil, errors.New("empty excluded domain")
			}
		}
		raw, err := json.Marshal(map[string]any{"domain": domains, "outboundTag": "exclude"})
		if err != nil {
			return nil, err
		}
		cfg, err := (&conf.RouterConfig{RuleList: []json.RawMessage{raw}}).Build()
		if err != nil {
			return nil, err
		}
		rules := cfg.Rule[0].Domain
		for _, r := range rules {
			if r.Type == router.Domain_Regex {
				if _, err := regexp.Compile(r.Value); err != nil {
					return nil, errors.New("invalid excluded domain regex")
				}
			}
		}
		e.domains, err = router.NewMphMatcherGroup(rules)
		if err != nil {
			return nil, err
		}
	}
	return e, nil
}

func (e *Exclusions) Matches(domain string, addr net.Address) bool {
	return e != nil && ((e.domains != nil && e.domains.ApplyDomain(domain)) ||
		(e.ips != nil && addr != nil && addr.Family().IsIP() && e.ips.Match(addr.IP())))
}

type InboundFilters struct{ byTag sync.Map }

func (s *InboundFilters) Set(tag string, e *Exclusions) {
	if e == nil || (e.domains == nil && e.ips == nil) {
		s.byTag.Delete(tag)
		return
	}
	s.byTag.Store(tag, e)
}

func (s *InboundFilters) Matches(tag, domain string, addr net.Address) bool {
	e, ok := s.byTag.Load(tag)
	return ok && e.(*Exclusions).Matches(domain, addr)
}
