package panel

import (
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"xrayq/api"
)

// ResolvedAPIConfig leaves the original file reference intact. Resolve once
// per start, not on each request or while a panel client is running.
func (n *NodesConfig) ResolvedAPIConfig() (*api.Config, error) {
	if n == nil || n.ApiConfig == nil {
		return nil, errors.New("missing ApiConfig")
	}
	cfg := *n.ApiConfig
	if cfg.KeyFile == "" {
		return &cfg, nil
	}
	switch n.PanelType {
	case "Xboard", "NewV2board", "V2board":
	default:
		return nil, errors.New("ApiKeyFile requires Xboard or UniProxy")
	}
	if cfg.Key != "" {
		return nil, errors.New("set either ApiKey or ApiKeyFile")
	}
	if !filepath.IsAbs(cfg.KeyFile) {
		return nil, errors.New("ApiKeyFile must be an absolute path")
	}
	u, err := url.Parse(cfg.APIHost)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())) {
		return nil, errors.New("ApiKeyFile requires an HTTPS panel or a local HTTP loopback address")
	}
	key, err := readAPIKey(cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	cfg.Key, cfg.KeyFile = key, ""
	return &cfg, nil
}

func readAPIKey(path string) (string, error) {
	// Projected secret volumes can use symlinks. Check the target before
	// opening it so that a FIFO or device cannot block startup.
	const maxBytes = 4096
	unreadable := errors.New("ApiKeyFile must be a readable regular file")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", unreadable
	}
	f, err := os.Open(path)
	if err != nil {
		return "", unreadable
	}
	defer f.Close()
	if current, err := f.Stat(); err != nil || !os.SameFile(info, current) {
		return "", unreadable
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", unreadable
	}
	key := strings.TrimSuffix(string(data), "\n")
	if len(key) < len(data) {
		key = strings.TrimSuffix(key, "\r")
	}
	if len(data) > maxBytes || key == "" || key == "CHANGE_ME" || !utf8.ValidString(key) ||
		strings.IndexFunc(key, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "", errors.New("ApiKeyFile requires one token without whitespace (4096 bytes maximum including line ending)")
	}
	return key, nil
}
