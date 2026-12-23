package compat

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
)

// GO-2026-6651. Reject pinning on this core even for nested transports.
// Token scanning also sees duplicate and escaped keys without logging values.
func CheckTLS(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	for {
		token, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New("invalid JSON")
		}
		s, ok := token.(string)
		if !ok || !strings.EqualFold(s, "pinnedPeerCertSha256") {
			continue
		}
		if rest := bytes.TrimSpace(data[dec.InputOffset():]); len(rest) > 0 && rest[0] == ':' {
			v, err := dec.Token()
			if err != nil || (v != nil && v != "") {
				return errors.New("pinnedPeerCertSha256 requires a patched core (GO-2026-6651), unsupported on Xray-core 26.3.27")
			}
		}
	}
}

func ReadJSON(path string, targets ...any) error {
	return JSONFiles(nil).ReadJSON(path, targets...)
}

// JSONFiles captures the exact configuration bytes consumed by one panel.
// The zero value performs uncached reads for CLI checks and new candidates.
type JSONFiles map[string][]byte

func (files JSONFiles) ReadJSON(path string, targets ...any) error {
	if path == "" {
		return nil
	}
	data, found := files[path]
	if !found {
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("cannot read %s", path)
		}
	}
	if err := CheckTLS(data); err != nil {
		return fmt.Errorf("%w in %s", err, path)
	}
	for _, target := range targets {
		if json.Unmarshal(data, target) != nil {
			return fmt.Errorf("invalid JSON in %s", path)
		}
	}
	if files != nil && !found {
		files[path] = data
	}
	return nil
}

func LoadOutbounds(path string) ([]conf.OutboundDetourConfig, DialPolicies, error) {
	return JSONFiles(nil).LoadOutbounds(path)
}

func (files JSONFiles) LoadOutbounds(path string) ([]conf.OutboundDetourConfig, DialPolicies, error) {
	var out []conf.OutboundDetourConfig
	var extra []struct {
		Pool poolField[json.RawMessage] `json:"sendThroughPool"`
	}
	if err := files.ReadJSON(path, &out, &extra); err != nil {
		return nil, nil, err
	}
	policies := DialPolicies{}
	seen := map[string]bool{}
	for i, o := range out {
		if o.Tag != "" && seen[o.Tag] {
			return nil, nil, fmt.Errorf("duplicate outbound tag at index %d", i)
		}
		seen[o.Tag] = true
		hasPool := extra[i].Pool.set
		if !strings.EqualFold(o.Protocol, "freedom") && !strings.EqualFold(o.Protocol, "direct") {
			if hasPool {
				return nil, nil, fmt.Errorf("outbound %d: sendThroughPool requires freedom", i)
			}
			continue
		}
		var selected policy
		var err error
		if o.Settings != nil {
			selected.rules, err = parseRules(*o.Settings)
			if err != nil {
				return nil, nil, fmt.Errorf("outbound %d: %w", i, err)
			}
		}
		if len(selected.rules) == 0 && !hasPool {
			continue
		}
		if o.Tag == "" || o.ProxySettings != nil || (o.StreamSetting != nil && o.StreamSetting.SocketSettings != nil && o.StreamSetting.SocketSettings.DialerProxy != "") {
			return nil, nil, fmt.Errorf("outbound %d: finalRules and sendThroughPool require a tagged, unchained freedom outbound", i)
		}
		if hasPool {
			if o.SendThrough != nil {
				return nil, nil, fmt.Errorf("outbound %d: use only one of sendThrough and sendThroughPool", i)
			}
			selected.pool, err = parsePool(extra[i].Pool.value)
			if err != nil {
				return nil, nil, fmt.Errorf("outbound %d: %w", i, err)
			}
		}
		policies[o.Tag] = selected
	}
	return out, policies, nil
}

func LoadInbounds(path string) ([]conf.InboundDetourConfig, map[string]*Exclusions, error) {
	return JSONFiles(nil).LoadInbounds(path)
}

func (files JSONFiles) LoadInbounds(path string) ([]conf.InboundDetourConfig, map[string]*Exclusions, error) {
	var in []conf.InboundDetourConfig
	var settings []struct {
		Tag      string
		Sniffing struct{ DomainsExcluded, IPsExcluded conf.StringList }
	}
	if err := files.ReadJSON(path, &in, &settings); err != nil {
		return nil, nil, err
	}
	filters := map[string]*Exclusions{}
	for i, s := range settings {
		if len(s.Sniffing.DomainsExcluded)+len(s.Sniffing.IPsExcluded) == 0 {
			continue
		}
		if s.Tag == "" || filters[s.Tag] != nil {
			return nil, nil, fmt.Errorf("inbound %d: sniffing exclusions require a unique tag", i)
		}
		e, err := NewExclusions(s.Sniffing.DomainsExcluded, s.Sniffing.IPsExcluded)
		if err != nil {
			return nil, nil, fmt.Errorf("inbound %d: invalid sniffing exclusions", i)
		}
		filters[s.Tag] = e
	}
	return in, filters, nil
}
