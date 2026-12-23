package controller

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

type intervalPair [2]int

func (p intervalPair) Intervals() (int, int) { return p[0], p[1] }

func TestXboardIntervals(t *testing.T) {
	c := Config{UpdatePeriodic: 50}
	check := func(src intervalSource, pull, push int) {
		t.Helper()
		a, b := c.intervals(src)
		if a != time.Duration(pull)*time.Second || b != time.Duration(push)*time.Second {
			t.Fatalf("got %s, %s", a, b)
		}
	}
	check(intervalPair{17, 44}, 50, 50)
	c.UsePanelInterval = true
	check(intervalPair{17, 44}, 17, 44)
	check(intervalPair{0, 999999}, 50, 50)
	c.PushInterval = 10
	check(intervalPair{17, 44}, 17, 10)
	c.PullInterval = 12
	check(nil, 12, 10)
	c.PullInterval = -5
	if c.ValidateIntervals() == nil {
		t.Fatal("negative interval accepted")
	}
}

func TestXboardSniffingDefaults(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *SniffingConfig
		want []string
	}{
		{"omitted section", nil, []string{"http", "tls", "quic"}},
		{"omitted list", &SniffingConfig{RouteOnly: true}, []string{"http", "tls"}},
		{"explicit empty", &SniffingConfig{DestOverride: []string{}}, []string{}},
		{"explicit legacy", &SniffingConfig{DestOverride: []string{"http", "tls", "quic", "fakedns"}}, []string{"http", "tls", "quic", "fakedns"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Config{Sniffing: tc.cfg}
			s := c.SniffingSettings()
			if s.DestOverride == nil || !reflect.DeepEqual([]string(*s.DestOverride), tc.want) {
				t.Fatalf("unexpected DestOverride: %v", s.DestOverride)
			}
			built, err := s.Build()
			if err != nil || !built.Enabled || built.RouteOnly != (tc.cfg == nil || tc.cfg.RouteOnly) || s.MetadataOnly ||
				!slices.Equal(built.DestinationOverride, tc.want) {
				t.Fatalf("unexpected sniffing configuration: %v, %v", built, err)
			}
		})
	}
}

func TestXboardSniffing(t *testing.T) {
	c := Config{}
	c.Sniffing = &SniffingConfig{DestOverride: []string{"tls"}, RouteOnly: true, DomainsExcluded: []string{"domain:example.org"}, IPsExcluded: []string{"192.0.2.0/24"}}
	s, e := c.SniffingSettings().Build()
	if e != nil || !s.RouteOnly || !reflect.DeepEqual(s.DestinationOverride, []string{"tls"}) || s.DomainsExcluded == nil {
		t.Fatal("sniffing options lost", e)
	}
	filters, e := c.SniffingExclusions()
	if e != nil || !filters.Matches("a.example.org", nil) || !filters.Matches("a.example.com", net.ParseAddress("192.0.2.1")) || filters.Matches("notexample.org", net.ParseAddress("192.0.3.1")) {
		t.Fatal("invalid exclusions", e)
	}
	c.Sniffing.DestOverride = []string{"invalid"}
	if _, e := c.SniffingSettings().Build(); e == nil {
		t.Fatal("invalid protocol accepted")
	}
	c.DisableSniffing = true
	if s, e := c.SniffingSettings().Build(); e != nil || s.Enabled {
		t.Fatal("DisableSniffing must override the options")
	}
}
