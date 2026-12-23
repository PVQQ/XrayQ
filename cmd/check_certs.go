package cmd

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"xrayq/panel"
	"github.com/spf13/cobra"
)

func newCertsCommand() *cobra.Command {
	var within time.Duration
	var asJSON bool
	cmd := &cobra.Command{
		Use: "certs", Short: "Report validity dates for local file-mode leaf certificates",
		Long: "Check the first certificate in each CertMode=file PEM chain. No private key, panel or ACME access is required. Exit nonzero for warnings or when no file-mode certificates were found.",
		Args: cobra.NoArgs, SilenceUsage: true, SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if within < 0 {
				return errors.New("--within must be non-negative")
			}
			file := cfgFile
			if file == "" {
				file = "config.yml"
			}
			var cfg panel.Config
			if err := readLocalConfig(file, &cfg); err != nil {
				return err
			}
			return reportCerts(cmd.OutOrStdout(), cfg.NodesConfig, time.Now(), within, asJSON)
		},
	}
	cmd.Flags().DurationVar(&within, "within", 7*24*time.Hour, "Fail if a certificate expires in this window (e.g. 336h, or 0 for current validity only)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Write a JSON array to stdout")
	return cmd
}

// Identify nodes by their zero-based config index. Do not include names,
// file paths, key material or underlying parser errors in monitoring output.
type certStatus struct {
	Node      int       `json:"node_index"`
	Status    string    `json:"status"`
	NotBefore time.Time `json:"not_before,omitzero"`
	NotAfter  time.Time `json:"not_after,omitzero"`
}

func inspectCert(index int, path string, now time.Time, within time.Duration) certStatus {
	row := certStatus{Node: index, Status: "unreadable"}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return row
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return row
	}
	// The first certificate in a full chain is the served leaf. Never
	// open KeyFile or attempt renewal when checking its lifetime.
	row.Status = "invalid"
	// Limit Decode to the first certificate. Otherwise it can skip damaged
	// PEM data and report the validity of an intermediate instead.
	start := bytes.Index(data, []byte("-----BEGIN CERTIFICATE-----"))
	if start < 0 || (start > 0 && data[start-1] != '\n') {
		return row
	}
	first, _, _ := bytes.Cut(data[start:], []byte("\n-----BEGIN "))
	block, _ := pem.Decode(first)
	if block == nil || block.Type != "CERTIFICATE" {
		return row
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !leaf.NotAfter.After(leaf.NotBefore) {
		return row
	}
	row.NotBefore, row.NotAfter = leaf.NotBefore.UTC(), leaf.NotAfter.UTC()
	switch {
	case now.Before(row.NotBefore):
		row.Status = "not_yet_valid"
	case !now.Before(row.NotAfter):
		row.Status = "expired"
	case !now.Add(within).Before(row.NotAfter):
		row.Status = "expiring"
	default:
		row.Status = "ok"
	}
	return row
}

func reportCerts(w io.Writer, nodes []*panel.NodesConfig, now time.Time, within time.Duration, asJSON bool) error {
	rows := make([]certStatus, 0)
	problems := 0
	for i, node := range nodes {
		if node == nil {
			return fmt.Errorf("Nodes[%d]: missing node configuration", i)
		}
		if node.ControllerConfig == nil || node.ControllerConfig.CertConfig == nil {
			continue
		}
		cert := node.ControllerConfig.CertConfig
		switch cert.CertMode {
		case "none", "http", "dns", "tls":
			continue
		case "file":
			row := inspectCert(i, cert.CertFile, now, within)
			rows = append(rows, row)
			if row.Status != "ok" {
				problems++
			}
		default:
			return fmt.Errorf("Nodes[%d]: unknown CertMode", i)
		}
	}
	if asJSON {
		if err := json.NewEncoder(w).Encode(rows); err != nil {
			return err
		}
	} else {
		for _, row := range rows {
			dates := ""
			if !row.NotAfter.IsZero() {
				dates = fmt.Sprintf(" | valid from %s to %s", row.NotBefore.Format(time.RFC3339), row.NotAfter.Format(time.RFC3339))
			}
			if _, err := fmt.Fprintf(w, "Nodes[%d]: %s%s\n", row.Node, row.Status, dates); err != nil {
				return err
			}
		}
	}
	if len(rows) == 0 {
		return errors.New("no file-mode certificates configured")
	}
	if problems != 0 {
		return fmt.Errorf("%d of %d file-mode certificates need attention", problems, len(rows))
	}
	return nil
}
