package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"
)

// The installer prepares a private copy on first import, or later to show the
// settings added by newer releases. Starting or reloading never writes YAML.
func init() {
	var output string
	var options importOptions
	var list, reality bool
	command := &cobra.Command{
		Use: "import-config", Short: "Prepare a private YAML copy for import or upgrade",
		Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !list && !reality {
				return prepareImport(cfgFile, output, options)
			}
			input, err := os.ReadFile(cfgFile)
			if err != nil {
				return err
			}
			lines := sniffingChoices
			if reality {
				lines = localRealityNodes
			}
			found, err := lines(input)
			for _, line := range found {
				fmt.Fprintln(cmd.OutOrStdout(), line)
			}
			return err
		},
	}
	command.Flags().StringVar(&output, "output", "", "New file for the imported config")
	command.Flags().Uint32Var(&options.limit, "fallback-limit", 100, "Kbps for nodes without RealityFallbackSpeedLimit, 0 keeps them unlimited")
	command.Flags().StringVar(&options.unset, "sniffing", "route", "For nodes that never mention sniffing: route (http, tls, quic, route only), override (http, tls, quic, replace destination), web (http, tls), xrayr (also quic, fakedns) or off")
	command.Flags().StringVar(&options.disabled, "disabled-sniffing", "off", "For nodes with DisableSniffing: true, same values")
	command.Flags().StringVar(&options.configured, "configured-sniffing", "keep", "For nodes with a Sniffing section: keep, or same values")
	command.Flags().BoolVar(&list, "list-sniffing", false, "Only list every node as unset, disabled or configured")
	command.Flags().BoolVar(&reality, "list-local-reality", false, "Only list the numbers of nodes using a local REALITY config")
	rootCmd.AddCommand(command)
}

type importOptions struct {
	limit                       uint32
	unset, disabled, configured string
}

// Keep legacy modes available for migrations and older clients.
var importProtocols = map[string]string{"route": "http, tls, quic", "override": "http, tls, quic", "web": "http, tls", "xrayr": "http, tls, quic, fakedns", "off": "http, tls"}

func prepareImport(source, output string, options importOptions) error {
	if source == "" || output == "" {
		return errors.New("specify -c SOURCE and --output NEW_FILE")
	}
	input, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	data, err := importDefaults(input, options)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

// Settings that XrayR does not have, written out so that an administrator can
// find and edit them. Values equal what an omitted field already does, except
// for the fallback limit and the sniffing choice in importOptions.
const (
	importGeo = `# XrayQ 新增：定时更新规则库。保存后自动生效，不断开连接
GeoUpdate:
  Enabled: true     # false 关闭定时更新，仍可手动运行 xrayq update_geo
  Frequency: weekly # daily 每天，weekly 每周，monthly 每月
  Weekday: Sun      # 每周用 Mon 到 Sun
  DayOfMonth: 1     # 每月用 1 到 28
  Time: "09:55"
  TimeZone: UTC     # 例如 America/New_York 或 Asia/Shanghai
`
	importController = `RealityFallbackSpeedLimit: %d # XrayQ 新增：REALITY 回落每条连接上传、下载各限多少 Kbps，0 不限速
UsePanelInterval: false # XrayQ 新增：true 使用面板下发的同步周期
PullInterval: 0 # XrayQ 新增：拉取配置和用户的间隔秒数，0 沿用 UpdatePeriodic 或面板周期
PushInterval: 0 # XrayQ 新增：上报流量和在线 IP 的间隔秒数，0 同上
RequireREALITY: false # XrayQ 新增：true 只接受面板下发的 Vless + REALITY，禁止本地覆盖
`
	importSwitch = `DisableSniffing: %t # true 完全关闭嗅探，下方 Sniffing 设置失效
`
	importSniffing = `# XrayQ 新增：域名嗅探。上方 DisableSniffing 为 true 时这一段不起作用
Sniffing:
  DestOverride: [%s] # 可选 http、tls、quic、fakedns
  RouteOnly: %t # true 只用嗅探到的域名选路由，仍按原 IP 连接
  MetadataOnly: false # true 不读取应用层内容
  DomainsExcluded: [] # 不覆盖这些域名，如 ["domain:example.org"]
  IPsExcluded: [] # 不覆盖这些目标 IP，如 ["192.0.2.0/24"]
`
)

func importNodes(text string) []*yaml.Node {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		panic(err)
	}
	return doc.Content[0].Content
}

// Append only missing keys, keeping explicit and merged values. Flow style
// mappings cannot hold comments, so write those as blocks.
func importMissing(target *yaml.Node, text string) (changed bool) {
	fields := importNodes(text)
	for i := 0; i < len(fields); i += 2 {
		if importField(target, fields[i].Value) != nil {
			continue
		}
		target.Content = append(target.Content, fields[i], fields[i+1])
		changed = true
	}
	if changed {
		target.Style &^= yaml.FlowStyle
	}
	return changed
}

func importPlain(n *yaml.Node) *yaml.Node {
	n.HeadComment, n.LineComment, n.FootComment = "", "", ""
	for _, child := range n.Content {
		importPlain(child)
	}
	return n
}

// A self-contained copy, without anchors or aliases. Flow style has no room
// for the comments of a block that it used to refer to.
func importClone(n *yaml.Node) *yaml.Node {
	c := *importTarget(n)
	c.Anchor, c.Content = "", slices.Clone(c.Content)
	for i, child := range c.Content {
		c.Content[i] = importClone(child)
		if c.Style&yaml.FlowStyle != 0 {
			importPlain(c.Content[i])
		}
	}
	return &c
}

// Give every alias to this value, or to something inside it, its own copy, so
// that the value can be replaced without changing or breaking other nodes.
func importDetach(root, old *yaml.Node) {
	anchored := map[*yaml.Node]bool{}
	var collect, expand func(*yaml.Node)
	collect = func(n *yaml.Node) {
		if n.Anchor != "" {
			anchored[n] = true
		}
		for _, child := range n.Content {
			collect(child)
		}
	}
	if collect(old); len(anchored) == 0 {
		return
	}
	expand = func(n *yaml.Node) {
		if n.Kind == yaml.AliasNode && anchored[n.Alias] {
			c := importPlain(importClone(n.Alias))
			c.HeadComment, c.LineComment, c.FootComment = n.HeadComment, n.LineComment, n.FootComment
			*n = *c
		}
		for _, child := range n.Content {
			expand(child)
		}
	}
	expand(root)
}

// Replace or append a key on this mapping itself. Never write through a YAML
// alias or merge, other nodes may share those settings.
func importPut(root, target *yaml.Node, name string, value *yaml.Node) {
	for i := 0; i < len(target.Content); i += 2 {
		if strings.EqualFold(target.Content[i].Value, name) {
			old := target.Content[i+1]
			importDetach(root, old)
			value.LineComment = old.LineComment
			target.Content[i+1] = value
			return
		}
	}
	target.Content = append(target.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: name}, value)
}

func importIndex(target *yaml.Node, key string) int {
	for i := 0; i < len(target.Content); i += 2 {
		if strings.EqualFold(target.Content[i].Value, key) {
			return i
		}
	}
	return -1
}

// Show the switch directly above the section it controls. Only move the one
// that this import added, never a line that was already in the file.
func importPair(target *yaml.Node, hadSwitch, hadSection bool) {
	s, d := importIndex(target, "Sniffing"), importIndex(target, "DisableSniffing")
	if s < 0 || d < 0 || d+2 == s || (hadSwitch && hadSection) {
		return
	}
	from, to := s, d+2 // below the switch
	if hadSection {
		from, to = d, s // above the section
	}
	pair := slices.Clone(target.Content[from : from+2])
	target.Content = slices.Delete(target.Content, from, from+2)
	if from < to {
		to -= 2
	}
	target.Content = slices.Insert(target.Content, to, pair...)
}

func importEqual(a, b *yaml.Node) bool {
	x, errX := yaml.Marshal(importPlain(importClone(a)))
	y, errY := yaml.Marshal(importPlain(importClone(b)))
	return errX == nil && errY == nil && bytes.Equal(x, y)
}

func importHas(target *yaml.Node, key string) bool { return importIndex(target, key) >= 0 }

func importBool(controller *yaml.Node, key string) bool {
	v := importField(controller, key)
	if v == nil {
		return false
	}
	on, _ := strconv.ParseBool(v.Value)
	return on
}

func sniffingOff(controller *yaml.Node) bool { return importBool(controller, "DisableSniffing") }

// A null section is the same as none.
func sniffingSection(controller *yaml.Node) *yaml.Node {
	if s := importField(controller, "Sniffing"); s != nil && s.Kind == yaml.MappingNode {
		return s
	}
	return nil
}

func sniffingProtocols(section *yaml.Node) []string {
	list := importField(section, "DestOverride")
	if list == nil || list.ShortTag() == "!!null" {
		return []string{"http", "tls"}
	}
	var protocols []string
	for _, item := range list.Content {
		protocols = append(protocols, importTarget(item).Value)
	}
	return protocols
}

func sniffingSummary(section *yaml.Node) string {
	protocols := sniffingProtocols(section)
	routeOnly := importBool(section, "RouteOnly")
	mode := "允许改写目标"
	if routeOnly {
		mode = "仅用于路由"
	}
	list := strings.Join(protocols, "、")
	if len(protocols) == 0 {
		list, mode = "[]", "无目标覆盖协议"
	} else if routeOnly && slices.Contains(protocols, "fakedns") {
		mode = "仅用于路由，FakeDNS 命中时还原目标"
	}
	return fmt.Sprintf("DestOverride=%s，RouteOnly=%t（%s），MetadataOnly=%t",
		list, routeOnly, mode, importBool(section, "MetadataOnly"))
}

func sniffingChoices(input []byte) ([]string, error) {
	_, _, nodes, err := importParse(input)
	if err != nil {
		return nil, err
	}
	var choices []string
	for i, item := range nodes.Content {
		node, state, summary := importTarget(item), "unset", ""
		if controller := importField(node, "ControllerConfig"); controller != nil {
			if sniffingOff(controller) {
				state = "disabled"
			} else if section := sniffingSection(controller); section != nil {
				state, summary = "configured", sniffingSummary(section)
			}
		}
		label := []string{fmt.Sprintf("%s 第 %d 个节点", state, i+1)}
		if panel := importField(node, "ApiConfig"); panel != nil {
			for _, key := range []string{"NodeID", "NodeType"} {
				if value := importField(panel, key); value != nil && value.Kind == yaml.ScalarNode {
					label = append(label, key+" "+value.Value)
				}
			}
		}
		if summary != "" {
			label = append(label, summary)
		}
		choices = append(choices, strings.Join(label, "，"))
	}
	return choices, nil
}

// Local REALITY settings take precedence in XrayQ, while XrayR merged the
// panel's. The migration stops at these nodes.
func localRealityNodes(input []byte) ([]string, error) {
	_, _, nodes, err := importParse(input)
	if err != nil {
		return nil, err
	}
	var found []string
	for i, item := range nodes.Content {
		c := importField(importTarget(item), "ControllerConfig")
		if c != nil && importBool(c, "EnableREALITY") && !importBool(c, "DisableLocalREALITYConfig") {
			found = append(found, strconv.Itoa(i+1))
		}
	}
	return found, nil
}

var errImportYAML = errors.New("check the YAML structure of Nodes and ControllerConfig before importing")

func importParse(input []byte) (doc, top, nodes *yaml.Node, err error) {
	doc = new(yaml.Node)
	dec := yaml.NewDecoder(bytes.NewReader(input))
	// Do not surface parser errors containing lines from the source config.
	if dec.Decode(doc) != nil || len(doc.Content) != 1 || dec.Decode(new(yaml.Node)) != io.EOF {
		return nil, nil, nil, errImportYAML
	}
	// Validate duplicate keys and alias cycles before following references.
	var root map[string]any
	if doc.Decode(&root) != nil {
		return nil, nil, nil, errImportYAML
	}
	nodes = importField(doc.Content[0], "Nodes")
	if nodes == nil || nodes.Kind != yaml.SequenceNode || len(nodes.Content) == 0 {
		return nil, nil, nil, errImportYAML
	}
	return doc, doc.Content[0], nodes, nil
}

func importDefaults(input []byte, options importOptions) ([]byte, error) {
	for _, mode := range []string{options.unset, options.disabled} {
		if importProtocols[mode] == "" {
			return nil, errors.New("sniffing must be route, override, web, xrayr or off")
		}
	}
	if options.configured != "keep" && importProtocols[options.configured] == "" {
		return nil, errors.New("configured sniffing must be keep, route, override, web, xrayr or off")
	}
	doc, top, nodes, err := importParse(input)
	if err != nil {
		return nil, err
	}
	changed := false
	settings := fmt.Sprintf(importController, options.limit)
	// Decide every node before changing any. Nodes can share settings through
	// YAML aliases and merges, and one answer must not leak into another node.
	type choice struct {
		controller *yaml.Node
		explicit   map[string]*yaml.Node // values this node must end up with
		mode       string
		off        bool
		// Whether the file had these on the node itself, not through a merge.
		hadSwitch, hadSection bool
	}
	choices := make([]choice, 0, len(nodes.Content))
	for _, item := range nodes.Content {
		node := importTarget(item)
		if node.Kind != yaml.MappingNode {
			return nil, errImportYAML
		}
		controller := importField(node, "ControllerConfig")
		if controller == nil {
			controller = &yaml.Node{Kind: yaml.MappingNode}
			node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "ControllerConfig"}, controller)
		} else if controller.ShortTag() == "!!null" {
			controller.Kind, controller.Tag, controller.Value = yaml.MappingNode, "!!map", ""
		}
		if controller.Kind != yaml.MappingNode {
			return nil, errImportYAML
		}
		c := choice{controller: controller, explicit: map[string]*yaml.Node{}, off: sniffingOff(controller),
			hadSwitch: importHas(controller, "DisableSniffing"), hadSection: importHas(controller, "Sniffing")}
		for fields, i := importNodes(settings), 0; i < len(fields); i += 2 {
			if v := importField(controller, fields[i].Value); v != nil {
				c.explicit[fields[i].Value] = importClone(v)
			}
		}
		section := sniffingSection(controller)
		switch {
		case c.off:
			c.mode = options.disabled
		case section != nil:
			c.mode = options.configured
		default:
			c.mode = options.unset
		}
		if c.mode != "keep" {
			c.off = c.mode == "off"
		}
		if section != nil {
			// Switching off keeps the list for later.
			section = importClone(section)
			if c.mode == "route" || c.mode == "override" {
				importPut(section, section, "RouteOnly", importNodes("RouteOnly: " + strconv.FormatBool(c.mode == "route"))[1])
				importPut(section, section, "MetadataOnly", importNodes("MetadataOnly: false")[1])
			}
			if c.mode != "keep" && c.mode != "off" {
				list := importNodes("DestOverride: [" + importProtocols[c.mode] + "]")[1]
				if importField(section, "DestOverride") == nil || !slices.Equal(sniffingProtocols(section), strings.Split(importProtocols[c.mode], ", ")) {
					importPut(section, section, "DestOverride", list)
				}
			}
			c.explicit["Sniffing"] = section
		}
		choices = append(choices, c)
	}
	for _, c := range choices {
		changed = importMissing(c.controller, settings) || changed
		// Another entry may refer to these same settings through an alias.
		if c.explicit["Sniffing"] == nil && (sniffingSection(c.controller) == nil || !importHas(c.controller, "Sniffing")) {
			section := importNodes(fmt.Sprintf(importSniffing, importProtocols[c.mode], c.mode == "route"))
			importPut(doc, c.controller, "Sniffing", section[1])
			for i := 0; i < len(c.controller.Content); i += 2 {
				if strings.EqualFold(c.controller.Content[i].Value, "Sniffing") {
					c.controller.Content[i].HeadComment = section[0].HeadComment
				}
			}
			// Also when it is inherited, so that the pair can be read in one place.
			if !importHas(c.controller, "DisableSniffing") {
				c.controller.Content = append(c.controller.Content, importNodes(fmt.Sprintf(importSwitch, c.off))...)
			}
			c.controller.Style &^= yaml.FlowStyle
			changed = true
		}
	}
	// Settings added to one node can show through a merge and hide those of
	// another. Write the right value on the node itself. Every pass only fixes
	// a node for good, so this settles.
	for pending, pass := true, 0; pending; pass++ {
		if pass > len(choices)+1 {
			return nil, errImportYAML
		}
		pending = false
		for _, c := range choices {
			for _, name := range []string{"RealityFallbackSpeedLimit", "UsePanelInterval", "PullInterval", "PushInterval", "RequireREALITY", "Sniffing"} {
				if want := c.explicit[name]; want != nil && !importEqual(importField(c.controller, name), want) {
					importPut(doc, c.controller, name, importClone(want))
					pending, changed = true, true
				}
			}
			if sniffingOff(c.controller) != c.off {
				importPut(doc, c.controller, "DisableSniffing", &yaml.Node{Kind: yaml.ScalarNode, Value: strconv.FormatBool(c.off)})
				pending, changed = true, true
			}
		}
	}
	for _, c := range choices {
		importPair(c.controller, c.hadSwitch, c.hadSection)
	}
	if importMissing(top, importGeo) {
		changed = true
		// Show the global section above a possibly long node list.
		for i := 0; i < len(top.Content); i += 2 {
			if strings.EqualFold(top.Content[i].Value, "Nodes") {
				last := len(top.Content) - 2
				top.Content = slices.Insert(top.Content[:last:last], i, top.Content[last:]...)
				break
			}
		}
	}
	if !changed {
		return spaceNodes(input, nodes), nil
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if enc.Encode(doc) != nil || enc.Close() != nil {
		return nil, errImportYAML
	}
	_, _, written, err := importParse(buf.Bytes())
	if err != nil {
		return nil, err
	}
	return spaceNodes(buf.Bytes(), written), nil
}

// Use YAML item positions so nested lists and literal strings stay untouched.
func spaceNodes(data []byte, nodes *yaml.Node) []byte {
	if len(nodes.Content) < 2 || nodes.Style&yaml.FlowStyle != 0 {
		return data
	}
	lines := strings.Split(string(data), "\n")
	gap := ""
	if strings.HasSuffix(lines[0], "\r") {
		gap = "\r"
	}
	for _, item := range nodes.Content[1:] {
		i := item.Line - 1
		if i <= 0 || i >= len(lines) {
			continue
		}
		if !strings.HasPrefix(strings.TrimSpace(lines[i]), "-") {
			if strings.TrimSpace(lines[i-1]) != "-" {
				continue
			}
			i--
		}
		for i > 0 && strings.HasPrefix(strings.TrimSpace(lines[i-1]), "#") {
			i--
		}
		if i > 0 && strings.TrimSpace(lines[i-1]) != "" {
			lines[i] = gap + "\n" + lines[i]
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

func importTarget(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

// Respect case-insensitive keys, shared controller anchors and explicit values
// inherited via a YAML merge, including a zero limit.
func importField(n *yaml.Node, key string) *yaml.Node {
	if n.Kind != yaml.MappingNode {
		return nil
	}
	var merged *yaml.Node
	for i := 0; i < len(n.Content); i += 2 {
		k, v := n.Content[i], importTarget(n.Content[i+1])
		if strings.EqualFold(k.Value, key) {
			return v
		}
		if k.ShortTag() == "!!merge" {
			merged = v
		}
	}
	if merged == nil {
		return nil
	}
	if merged.Kind != yaml.SequenceNode {
		return importField(merged, key)
	}
	for _, m := range merged.Content {
		if v := importField(importTarget(m), key); v != nil {
			return v
		}
	}
	return nil
}
