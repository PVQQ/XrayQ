package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"xrayq/release/geodata"
	"github.com/spf13/cobra"
)

func newGeodataCommand() *cobra.Command {
	var dir string
	var asJSON bool
	cmd := &cobra.Command{
		Use: "geodata", Short: "Compare geoip.dat and geosite.dat with this build's snapshot",
		Args: cobra.NoArgs, SilenceUsage: true, SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			path := dir
			if path == "" {
				path = filepath.Dir(cfgFile)
			}
			return checkGeodata(cmd.OutOrStdout(), path, asJSON)
		},
	}
	cmd.Flags().StringVar(&dir, "dir", "", "Directory to inspect (default: directory of -c, otherwise current directory)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Write both file results to stdout as JSON")
	return cmd
}

type geodataResult struct {
	File     string `json:"file"`
	Status   string `json:"status"`
	Expected string `json:"expected_sha256"`
	Actual   string `json:"sha256,omitempty"`
}

func checkGeodata(w io.Writer, dir string, asJSON bool) error {
	fields := strings.Fields(geodata.SHA256SUMS)
	files := []string{"geoip.dat", "geosite.dat"}
	results := make([]geodataResult, len(files))
	matched := true
	for i, name := range files {
		// Use fixed names even if the release manifest is malformed.
		if len(fields) != 2*len(files) || fields[2*i+1] != name {
			return errors.New("invalid embedded geodata manifest")
		}
		expected := fields[2*i]
		if digest, err := hex.DecodeString(expected); err != nil || len(digest) != sha256.Size {
			return errors.New("invalid embedded geodata digest")
		}
		result := inspectGeodata(dir, name, expected)
		results[i] = result
		matched = matched && result.Status == "match"
	}
	if asJSON {
		if err := json.NewEncoder(w).Encode(results); err != nil {
			return err
		}
	} else {
		for _, r := range results {
			if _, err := fmt.Fprintf(w, "%s: %s\n", r.File, r.Status); err != nil {
				return err
			}
		}
	}
	if !matched {
		return errors.New("could not confirm both files match this build's snapshot")
	}
	return nil
}

func inspectGeodata(dir, name, expected string) geodataResult {
	r := geodataResult{File: name, Expected: expected, Status: "unreadable"}
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		r.Status = "missing"
		return r
	}
	if err != nil {
		return r
	}
	if !info.Mode().IsRegular() {
		r.Status = "not_regular"
		return r
	}
	f, err := os.Open(path)
	if err != nil {
		return r
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(info, opened) {
		return r
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return r
	}
	r.Actual = hex.EncodeToString(hash.Sum(nil))
	r.Status = "different"
	if r.Actual == expected {
		r.Status = "match"
	}
	return r
}
