package compat

import (
	"net/netip"
	"sort"
	"time"

	"github.com/xtls/xray-core/infra/conf"
)

// SourcePlan describes a single address family for new connections. The
// addresses are in configured order. A zero Next means a fixed address.
type SourcePlan struct {
	Tag       string
	Addresses []netip.Addr
	Current   int
	Next      time.Time
	Following int // index in use from Next on
}

func (p *sourcePool) next(now time.Time) time.Time {
	if p.interval > 0 {
		return time.Unix((p.slot(now)+1)*p.interval*60, 0).UTC()
	}
	// Ask the scheduler itself, so that clock changes cannot make the two
	// disagree. Three days exceed the longest gap between daily times.
	minute, current := now.Truncate(time.Minute), p.slot(now)
	n := 1 + sort.Search(3*24*60, func(i int) bool {
		return p.slot(minute.Add(time.Duration(i+1)*time.Minute)) > current
	})
	return minute.Add(time.Duration(n) * time.Minute).In(p.zone)
}

// SourcePlans shares the runtime scheduler. Report literal sendThrough IPs
// too, but never guess a source for a subnet, srcip, origin or wildcard.
func (policies DialPolicies) SourcePlans(out []conf.OutboundDetourConfig, now time.Time) []SourcePlan {
	var plans []SourcePlan
	for _, o := range out {
		if o.SendThrough != nil {
			if ip, err := netip.ParseAddr(*o.SendThrough); err == nil && !ip.Unmap().IsUnspecified() {
				plans = append(plans, SourcePlan{Tag: o.Tag, Addresses: []netip.Addr{ip.Unmap()}})
			}
		}
		pool := policies[o.Tag].pool
		if pool == nil {
			continue
		}
		for _, v4 := range []bool{true, false} {
			list, index := pool.sources(v4, now)
			if len(list) == 0 {
				continue
			}
			plan := SourcePlan{Tag: o.Tag, Current: index}
			for _, a := range list {
				ip, _ := netip.AddrFromSlice(a.IP())
				plan.Addresses = append(plan.Addresses, ip.Unmap())
			}
			if len(list) > 1 {
				// A clock change that skips several daily times can go all the
				// way round a short list. Announce the next different address.
				plan.Next, plan.Following = now, index
				for plan.Following == index {
					plan.Next = pool.next(plan.Next)
					_, plan.Following = pool.sources(v4, plan.Next)
				}
			}
			plans = append(plans, plan)
		}
	}
	return plans
}
