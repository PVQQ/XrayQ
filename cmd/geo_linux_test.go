package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestXboardGeoControl(t *testing.T) {
	d := t.TempDir()
	other := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", d)
	t.Setenv("xray.location.asset", other)
	for _, dir := range []string{d, other} {
		for _, f := range []string{"geoip.dat", "geosite.dat"} {
			writeReloadFile(t, filepath.Join(dir, f), dir)
		}
	}
	var calls atomic.Int32
	var refuse atomic.Bool
	closeGeo := listenGeo(filepath.Join(d, "config.yml"), func(verify func() error) error {
		if refuse.Load() {
			return errors.New("rejected")
		}
		if err := verify(); err != nil {
			return err
		}
		calls.Add(1)
		return nil
	})
	defer closeGeo()
	pid := os.Getpid()
	for _, probe := range []bool{true, false} {
		if err := requestGeo(pid, d, probe); err == nil {
			t.Fatal("acknowledged a pair outside the core's asset directory")
		}
	}
	t.Setenv("xray.location.asset", d)
	if err := requestGeo(pid, d, true); err != nil {
		t.Fatal(err)
	}
	if err := requestGeo(pid, other, false); err == nil {
		t.Fatal("mismatched hashes accepted")
	}
	if calls.Load() != 0 {
		t.Fatal("probe or mismatch activated rules")
	}
	if err := requestGeo(pid, d, false); err != nil {
		t.Fatal(err)
	}
	refuse.Store(true)
	if err := requestGeo(pid, d, false); err == nil {
		t.Fatal("failed reload acknowledged")
	}
	if calls.Load() != 1 {
		t.Fatal("incorrect activation count")
	}
}
