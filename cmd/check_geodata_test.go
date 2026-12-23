package cmd

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestXboardGeodataSnapshot(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		f, err := os.Open(filepath.Join("../release/geodata", name+".gz"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		reader, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		out, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(out, reader)
		if closeErr := out.Close(); err != nil || closeErr != nil {
			t.Fatal(err, closeErr)
		}
	}
	old := cfgFile
	t.Cleanup(func() { cfgFile = old })
	cfgFile = filepath.Join(dir, "absent.yml")
	var buf bytes.Buffer
	cmd := newGeodataCommand()
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var rows []geodataResult
	if err := json.Unmarshal(buf.Bytes(), &rows); err != nil || len(rows) != 2 {
		t.Fatalf("invalid snapshot report: %s", &buf)
	}
	for i, name := range []string{"geoip.dat", "geosite.dat"} {
		r := rows[i]
		if r.File != name || r.Status != "match" || len(r.Expected) != 64 || r.Actual != r.Expected {
			t.Fatalf("invalid digest for %s: %+v", name, r)
		}
	}
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	t.Setenv("XRAY_LOCATION_CONFIG", dir)
	t.Setenv("xray.location.asset", dir)
	staged := t.TempDir()
	config := filepath.Join(staged, "config.yml")
	writeReloadFile(t, config, reloadExample)
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		writeReloadFile(t, filepath.Join(staged, name), "broken")
	}
	if err := checkFile(config, staged, nil); err == nil || !strings.Contains(err.Error(), "reference categories") {
		t.Fatalf("expected rejection of the staged pair despite a valid environment override, got %v", err)
	}
	if os.Getenv("xray.location.asset") != dir {
		t.Fatal("check did not restore the asset override")
	}
	if err := os.WriteFile(filepath.Join(dir, "geoip.dat"), []byte("custom"), 0600); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := checkGeodata(&buf, dir, false); err == nil || buf.String() != "geoip.dat: different\ngeosite.dat: match\n" {
		t.Fatalf("mixed pair: %v %q", err, &buf)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "geoip.dat")); err != nil || string(got) != "custom" {
		t.Fatal("modified the custom database")
	}
}

func TestXboardGeodataMissingAndNonRegular(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "geosite.dat")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	cmd := newGeodataCommand()
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"--dir", dir, "--json"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("missing pair accepted")
	}
	var rows []geodataResult
	if err := json.Unmarshal(buf.Bytes(), &rows); err != nil || len(rows) != 2 || rows[0].Status != "missing" || rows[1].Status != "not_regular" || strings.Contains(buf.String(), dir) {
		t.Fatalf("bad failure report: %s", &buf)
	}
	if err := os.Symlink("geosite.dat", filepath.Join(dir, "geoip.dat")); err != nil {
		t.Skip("symlinks unavailable")
	}
	buf.Reset()
	if err := checkGeodata(&buf, dir, false); err == nil || strings.Count(buf.String(), "not_regular") != 2 {
		t.Fatal("followed a symlink")
	}
}
