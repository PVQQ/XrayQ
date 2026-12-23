package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"xrayq/internal/targetmux"
	"xrayq/panel"
	"xrayq/service/controller"
)

const multiFile = "multi-sni.yml"

// Apply to a freshly decoded snapshot only. A NodeID must identify exactly one
// parent across panels, even when different panels use the same numeric IDs.
func loadMulti(file string, cfg *panel.Config) error {
	path := filepath.Join(filepath.Dir(file), multiFile)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return errors.New("multi-sni.yml must be a regular file up to 1 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return errors.New("cannot read multi-sni.yml")
	}
	defer f.Close()
	dec := yaml.NewDecoder(io.LimitReader(f, (1<<20)+1))
	var doc yaml.Node
	err = dec.Decode(&doc)
	if err == io.EOF {
		return nil
	}
	if err != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode ||
		dec.Decode(new(yaml.Node)) != io.EOF {
		return errors.New("multi-sni.yml requires a single NodeID mapping")
	}
	seen := make(map[int]bool)
	items := doc.Content[0].Content
	for i := 0; i < len(items); i += 2 {
		key, list := items[i], items[i+1]
		id, err := strconv.Atoi(key.Value)
		if err != nil || id <= 0 || strconv.Itoa(id) != key.Value || seen[id] ||
			key.Kind != yaml.ScalarNode || list.Kind != yaml.SequenceNode || len(list.Content) == 0 {
			return fmt.Errorf("multi-sni.yml line %d: expected a unique positive NodeID and nonempty list", key.Line)
		}
		seen[id] = true
		var parent *panel.NodesConfig
		for _, n := range cfg.NodesConfig {
			if n != nil && n.ApiConfig != nil && n.ApiConfig.NodeID == id {
				if parent != nil {
					return fmt.Errorf("multi-sni.yml: ambiguous NodeID %d", id)
				}
				parent = n
			}
		}
		if parent == nil || parent.PanelType != "Xboard" || parent.ApiConfig.NodeType != "Vless" {
			return fmt.Errorf("multi-sni.yml: expected Xboard Vless parent %d", id)
		}
		if parent.ControllerConfig == nil {
			parent.ControllerConfig = new(controller.Config)
		}
		c := parent.ControllerConfig
		if len(c.AdditionalRealityTargets) > 0 {
			return fmt.Errorf("multi-sni.yml: remove inline targets for NodeID %d", id)
		}
		c.RequireREALITY = true
		names := make(map[string]bool)
		for _, entry := range list.Content {
			name := strings.ToLower(entry.Value)
			if entry.Kind != yaml.ScalarNode || entry.ShortTag() != "!!str" || !strings.Contains(name, ".") {
				return fmt.Errorf("multi-sni.yml: expected domain at line %d", entry.Line)
			}
			if !names[name] {
				names[name] = true
				c.AdditionalRealityTargets = append(c.AdditionalRealityTargets, targetmux.Target{ServerName: name, Dest: name + ":443"})
			}
		}
		if len(names) > 31 || c.CheckTargets() != nil {
			return fmt.Errorf("multi-sni.yml: invalid domain, local REALITY override or too many entries for NodeID %d", id)
		}
	}
	return nil
}
