package cmd

import (
	"path/filepath"
	"testing"

	"xrayq/panel"
)

func TestXboardGeoPlan(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.yml")
	writeReloadFile(t, file, reloadExample)
	before, err := reloadCandidate(file)
	if err != nil {
		t.Fatal(err)
	}
	def, err := before.GeoUpdate.Plan()
	if err != nil || !def.Enabled || def.Calendar != "Sun *-*-* 09:55:00 UTC" || def.GeoIPSum != def.GeoIP+".sha256sum" || def.GeoSiteSum != def.GeoSite+".sha256sum" {
		t.Fatal(def, err)
	}
	writeReloadFile(t, file, reloadExample+`GeoUpdate:
  GeoIPURL: https://rules.example/ip.dat
  GeoSiteURL: https://rules.example/sites.dat
  GeoIPSHA256URL: https://rules.example/ip.sha
  GeoSiteSHA256URL: https://rules.example/sites.sha
  Frequency: weekly
  Weekday: Wed
  Time: "04:15"
  TimeZone: America/New_York
`)
	after, err := reloadCandidate(file)
	if err != nil {
		t.Fatal(err)
	}
	if !onlyGeoChanged(*before, *after) || onlyGeoChanged(*after, *after) {
		t.Fatal("unexpected config reload decision")
	}
	p, err := after.GeoUpdate.Plan()
	if err != nil || !p.Enabled || p.Calendar != "Wed *-*-* 04:15:00 America/New_York" || p.GeoIP != "https://rules.example/ip.dat" || p.GeoSite != "https://rules.example/sites.dat" || p.GeoIPSum != "https://rules.example/ip.sha" || p.GeoSiteSum != "https://rules.example/sites.sha" {
		t.Fatal(p, err)
	}
	after.NodesConfig[0].ApiConfig.NodeID = 2
	if onlyGeoChanged(*before, *after) {
		t.Fatal("node change ignored")
	}
	for f, want := range map[string]string{"daily": "*-*-* 09:55:00 UTC", "monthly": "*-*-15 09:55:00 UTC"} {
		p, err := (panel.GeoUpdate{Frequency: f, DayOfMonth: 15}).Plan()
		if err != nil || p.Calendar != want {
			t.Fatal(p, err)
		}
	}
	for _, bad := range []panel.GeoUpdate{
		{Time: "24:00"}, {Time: "03:60"}, {Weekday: "bad"}, {TimeZone: "bad/area"}, {Frequency: "hourly"}, {DayOfMonth: 29},
		{GeoIPURL: "http://example.org/ip.dat"}, {GeoSiteURL: "https://user:pass@example.org/x"}, {GeoIPURL: "file:///etc/hosts"},
		{GeoIPSHA256URL: "https://bad.example/x\ninvalid"}, {TimeZone: "UTC\n[Unit]"}, {GeoSiteURL: "https://host/a?secret"},
	} {
		if _, err := bad.Plan(); err == nil {
			t.Fatalf("accepted invalid plan %+v", bad)
		}
	}
}

func TestXboardGeoSwitch(t *testing.T) {
	file := filepath.Join(t.TempDir(), "config.yml")
	read := func(value string) *panel.Config {
		t.Helper()
		writeReloadFile(t, file, reloadExample+"GeoUpdate:\n  Enabled: "+value+"\n")
		cfg, err := reloadCandidate(file)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := cfg.GeoUpdate.Plan()
		if err != nil || plan.Enabled != (value == "true") || plan.GeoIP == "" {
			t.Fatal("wrong GeoUpdate default or missing manual download", plan, err)
		}
		return cfg
	}
	on, off := read("true"), read("false")
	if !onlyGeoChanged(*on, *off) || !onlyGeoChanged(*off, *on) || onlyGeoChanged(*off, *read("false")) {
		t.Fatal("switching GeoUpdate should preserve current connections")
	}
	writeReloadFile(t, file, reloadExample+"GeoUpdate:\n  Enabled: typo\n")
	if _, err := reloadCandidate(file); err == nil {
		t.Fatal("accepted invalid switch")
	}
}
