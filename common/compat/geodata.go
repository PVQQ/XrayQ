package compat

import (
	"github.com/xtls/xray-core/app/router"
	"slices"
)

// Xray-core 26.3.27 shares named IP sets for the process lifetime, using the
// category names alone as the key. Compile anonymous CIDRs so a new generation
// sees the new bytes. Preserve the union BEFORE negation for multiple !tags.
func FreshGeoIPs(groups []*router.GeoIP) []*router.GeoIP {
	var anonymous []*router.GeoIP
	var positive, negative *router.GeoIP
	for _, g := range groups {
		if g.CountryCode == "" {
			anonymous = append(anonymous, g)
			continue
		}
		target := &positive
		if g.ReverseMatch {
			target = &negative
		}
		if *target == nil {
			*target = &router.GeoIP{ReverseMatch: g.ReverseMatch}
		}
		(*target).Cidr = append((*target).Cidr, g.Cidr...)
	}
	if positive != nil {
		anonymous = append(anonymous, positive)
	}
	if negative != nil {
		anonymous = append(anonymous, negative)
	}
	return anonymous
}

// Rebuild just the matchers. Keep the same rotation plan and transport settings.
func (policies DialPolicies) RefreshGeo() (DialPolicies, error) {
	fresh := make(DialPolicies, len(policies))
	for tag, p := range policies {
		p.rules = slices.Clone(p.rules)
		for i, r := range p.rules {
			m, err := matchIPs(r.spec)
			if err != nil {
				return nil, err
			}
			p.rules[i].ips = m
		}
		fresh[tag] = p
	}
	return fresh, nil
}

func (e *Exclusions) RefreshGeo() (*Exclusions, error) {
	return NewExclusions(e.domainSpec, e.ipSpec)
}
