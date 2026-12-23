package compat

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
	_ "time/tzdata" // For servers without a system time zone database.

	xnet "github.com/xtls/xray-core/common/net"
)

// Each pool is compiled once. A time slot is shared by all new sockets on
// this outbound, including after a restart. Existing sockets are never touched.
type sourcePool struct {
	v4, v6   []xnet.Address
	interval int64
	daily    []int
	zone     *time.Location
}

// A missing family uses the system default. Never silently treat a null
// value as missing, or let a repeated JSON key replace a source list.
type poolField[T any] struct {
	value T
	set   bool
}

func (f *poolField[T]) UnmarshalJSON(raw []byte) error {
	if f.set || bytes.Equal(raw, []byte("null")) {
		return errors.New("duplicate or null source pool field")
	}
	f.set = true
	return json.Unmarshal(raw, &f.value)
}

func parsePool(raw json.RawMessage) (*sourcePool, error) {
	var c struct {
		IPv4     poolField[[]string] `json:"ipv4"`
		IPv6     poolField[[]string] `json:"ipv6"`
		Interval poolField[int64]    `json:"intervalMinutes"`
		Daily    poolField[[]string] `json:"dailyAt"`
		Offset   poolField[string]   `json:"utcOffset"`
		Zone     poolField[string]   `json:"timeZone"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&c) != nil {
		return nil, errors.New("invalid sendThroughPool options (check field names, types, nulls and duplicates)")
	}
	if len(c.IPv4.value)+len(c.IPv6.value) == 0 {
		return nil, errors.New("sendThroughPool requires at least one source address")
	}
	if c.Interval.set == c.Daily.set {
		return nil, errors.New("select intervalMinutes or dailyAt, not both")
	}
	var p sourcePool
	var err error
	if p.v4, err = poolAddresses(c.IPv4.value, true); err != nil {
		return nil, err
	}
	if p.v6, err = poolAddresses(c.IPv6.value, false); err != nil {
		return nil, err
	}
	if c.Interval.set {
		if c.Interval.value <= 0 || c.Interval.value > math.MaxInt32 || c.Offset.set || c.Zone.set {
			return nil, errors.New("intervalMinutes must be between 1 and 2147483647 and cannot use utcOffset or timeZone")
		}
		p.interval = c.Interval.value
		return &p, nil
	}
	if len(c.Daily.value) == 0 {
		return nil, errors.New("dailyAt must contain at least one HH:MM time")
	}
	for _, s := range c.Daily.value {
		t, e := time.Parse("15:04", s)
		if e != nil || t.Format("15:04") != s {
			return nil, errors.New("dailyAt requires 24-hour HH:MM times")
		}
		p.daily = append(p.daily, 60*t.Hour()+t.Minute())
	}
	slices.Sort(p.daily)
	for i := 1; i < len(p.daily); i++ {
		if p.daily[i] == p.daily[i-1] {
			return nil, errors.New("duplicate dailyAt time")
		}
	}
	p.zone = time.UTC
	if c.Offset.set && c.Zone.set {
		return nil, errors.New("use only one of utcOffset and timeZone")
	}
	if c.Zone.set {
		// LoadLocation also accepts "" and "Local", which hide the actual zone.
		name := c.Zone.value
		if name != "UTC" && !strings.Contains(name, "/") {
			return nil, errors.New("timeZone requires an IANA name such as America/New_York, or UTC")
		}
		if p.zone, err = time.LoadLocation(name); err != nil {
			return nil, errors.New("unknown timeZone, use an IANA name such as America/New_York")
		}
	}
	if c.Offset.set {
		s := c.Offset.value
		if len(s) != 6 || (s[0] != '+' && s[0] != '-') {
			return nil, errors.New("utcOffset requires ±HH:MM")
		}
		t, e := time.Parse("15:04", s[1:])
		if e != nil || t.Format("15:04") != s[1:] || t.Hour()*60+t.Minute() > 14*60 {
			return nil, errors.New("invalid utcOffset")
		}
		offset := (t.Hour()*60 + t.Minute()) * 60
		if s[0] == '-' {
			offset = -offset
		}
		p.zone = time.FixedZone("", offset)
	}
	return &p, nil
}

func poolAddresses(values []string, v4 bool) ([]xnet.Address, error) {
	if values != nil && len(values) == 0 {
		return nil, errors.New("omit unused source address families instead of an empty list")
	}
	seen := make(map[netip.Addr]bool, len(values))
	var out []xnet.Address
	for i, s := range values {
		ip, err := netip.ParseAddr(s)
		if err != nil || ip.Is4() != v4 || ip.Is4In6() || ip.Zone() != "" || seen[ip] ||
			(!ip.IsGlobalUnicast() && !ip.IsLoopback()) {
			family := "ipv6"
			if v4 {
				family = "ipv4"
			}
			return nil, fmt.Errorf("invalid or duplicate sendThroughPool.%s[%d]", family, i)
		}
		seen[ip] = true
		out = append(out, xnet.IPAddress(ip.AsSlice()))
	}
	return out, nil
}

// localMinute counts minutes on the local clock, as if they were UTC. While a
// clock change repeats an hour, stay at its last minute: every daily time then
// happens once, on its first occurrence, and the pool never steps back. Times
// that a change skips happen at the change.
func (p *sourcePool) localMinute(now time.Time) int64 {
	wall := func(t time.Time) int64 {
		_, offset := t.In(p.zone).Zone()
		s := t.Unix() + int64(offset)
		if s%60 < 0 {
			s -= 60
		}
		return s / 60
	}
	local := wall(now)
	if start, _ := now.In(p.zone).ZoneBounds(); !start.IsZero() {
		local = max(local, wall(start.Add(-time.Second)))
	}
	return local
}

// Slots use the Unix epoch. Daily schedules carry over at midnight even
// when the number of daily switches is not divisible by the pool length.
func (p *sourcePool) slot(now time.Time) int64 {
	if p.interval > 0 {
		minute := now.Truncate(time.Minute).Unix() / 60
		// Go truncates toward zero. Match the generator's floor division
		// even if a machine starts with its clock before the epoch.
		slot := minute / p.interval
		if minute%p.interval < 0 {
			slot--
		}
		return slot
	}
	local := p.localMinute(now)
	day, within := local/1440, local%1440
	if within < 0 {
		day--
		within += 1440
	}
	count := sort.SearchInts(p.daily, int(within)+1)
	return day*int64(len(p.daily)) + int64(count) - 1
}

func (p *sourcePool) sources(is4 bool, now time.Time) ([]xnet.Address, int) {
	addrs := p.v6
	if is4 {
		addrs = p.v4
	}
	if len(addrs) < 2 {
		return addrs, 0
	}
	n := int64(len(addrs))
	i := p.slot(now) % n
	if i < 0 {
		i += n
	}
	return addrs, int(i)
}
