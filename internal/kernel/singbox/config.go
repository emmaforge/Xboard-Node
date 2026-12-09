package singbox

import (
	"encoding/base64"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/geodata"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/go-viper/mapstructure/v2"
)

// M is a shorthand for building JSON-like maps
type M = map[string]interface{}

// blockAbuseDomainSuffixes / blockAbuseDomainRegexes are the
// v1.0.8 block-abuse rule's match lists (mirroring the xray kernel's
// `domain:` entries, which are suffix-match — hence domain_suffix,
// not domain, on this side). The regexes run under Go regexp (RE2),
// the same engine sing-box uses, so the test compiles them with
// regexp.Compile and checks the match behaviour directly.
var blockAbuseDomainSuffixes = []string{"xunlei.com", "sandai.net"}

var blockAbuseDomainRegexes = []string{
	`(.*\.|)(laomoe|jiyou|ssss|lolicp|vv1234|0z|4321q|868123|ksweb|mm126)\.(com|cloud|fun|cn|gs|xyz|cc)`,
	`(flows|miaoko)\.(pages)\.(dev)`,
}

func buildConfig(kcfg config.KernelConfig, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	var outbounds []M
	tags := make(map[string]bool)

	// Panel-defined custom outbounds (structured, converted to sing-box native)
	for _, co := range nc.CustomOutbounds {
		outbounds = append(outbounds, outboundConfigToSingbox(co))
		tags[strings.ToLower(co.Tag)] = true
	}

	// Static outbounds from local config file
	for _, co := range kcfg.CustomOutbound {
		tag, _ := co["tag"].(string)
		if tag != "" {
			tags[strings.ToLower(tag)] = true
		}
		outbounds = append(outbounds, M(co))
	}

	// Add default outbounds only if not already defined
	if !tags["direct"] {
		outbounds = append([]M{{"type": "direct", "tag": "direct"}}, outbounds...)
	}
	if !tags["block"] {
		outbounds = append(outbounds, M{"type": "block", "tag": "block"})
	}

	cfg := M{
		"log": M{
			"level":     kcfg.LogLevel,
			"timestamp": true,
		},
		"outbounds": outbounds,
	}

	inbound := buildInbound(nc, users, tc)
	if inbound != nil {
		cfg["inbounds"] = []M{inbound}
		// BT-proto blocking (v1.0.8) needs protocol sniffing so the
		// "bittorrent" rule can match: without sniff the router only
		// sees the raw stream. Gated strictly on the toggle — off
		// means no sniff fields at all. The JSON field is "sniff"
		// (option/inbound.go:53, InboundOptions.SniffEnabled), NOT
		// "sniff_enabled". sniff_override_destination is deliberately
		// NOT set: it would rewrite destinations and change routing
		// behaviour. buildInbound's signature is untouched.
		if kcfg.BlockBTProto {
			inbound["sniff"] = true
		}
	}

	// Merge panel routes and static config routes
	cfg["route"] = buildRoutes(nc.Routes, nc.CustomRouteRules, mergeRouteList(nc.CustomRoutes, kcfg.CustomRoute))

	// Built-in block rules: ad-blocking (v1.0.5, stacked to three
	// rule-sets in v1.0.7) plus the v1.0.8 route-block rules. All of
	// them are built into ONE rules slice and ONE sets slice, then
	// inserted with a single insertAfterPrivateBlocks call and a
	// single route["rule_set"] assignment — a second assignment
	// would clobber the ads sets. Order after the private blocks:
	// ads first (preserving current behaviour), then bt-proto,
	// pt-tracker, smtp, antivirus, competitor, abuse.
	//
	// Category rules (ads, pt-tracker, antivirus, competitor) emit
	// one block rule per stacked .srs rule-set whose data file is
	// actually present, so a failed download can never take the
	// node down (2026-11-27 incident: a geosite rule without its
	// data file killed nbnet-2006) — a missing file is simply
	// skipped and the remaining lists keep blocking. sing-box 1.12
	// removed the legacy geosite.db, so the rules match through
	// local .srs rule_sets, not a geosite: field.
	if route, ok := cfg["route"].(M); ok {
		var rules []M
		var sets []M
		addRuleSet := func(rs geodata.AdsRuleSet) {
			rules = append(rules, M{
				"rule_set": rs.Tag,
				"outbound": "block",
			})
			sets = append(sets, M{
				"tag":    rs.Tag,
				"type":   "local",
				"format": "binary",
				"path":   rs.Path,
			})
		}
		if kcfg.BlockAds {
			for _, rs := range geodata.ReadyAdsRuleSets(geoDataDir(kcfg)) {
				addRuleSet(rs)
			}
		}
		if kcfg.BlockBTProto {
			// "protocol" is badoption.Listable[string]
			// (option/rule.go:74), so a bare string parses.
			rules = append(rules, M{
				"protocol": "bittorrent",
				"outbound": "block",
			})
		}
		if kcfg.BlockPTTracker {
			for _, rs := range geodata.ReadyBlockRuleSetsFor(geoDataDir(kcfg), geodata.BlockPTTrackerTags...) {
				addRuleSet(rs)
			}
		}
		if kcfg.BlockSMTP {
			// "port" is badoption.Listable[uint16]
			// (option/rule.go:89), so a bare int parses.
			rules = append(rules, M{
				"port":     25,
				"outbound": "block",
			})
		}
		if kcfg.BlockAntivirus {
			for _, rs := range geodata.ReadyBlockRuleSetsFor(geoDataDir(kcfg), geodata.BlockAntivirusTag) {
				addRuleSet(rs)
			}
		}
		if kcfg.BlockCompetitor {
			for _, rs := range geodata.ReadyBlockRuleSetsFor(geoDataDir(kcfg), geodata.BlockCompetitorTag) {
				addRuleSet(rs)
			}
		}
		if kcfg.BlockAbuse {
			// domain_suffix (NOT domain): xray's `domain:` prefix
			// is suffix-match, so both kernels must match the same
			// domains. "domain_regex" is a real field
			// (option/rule.go:79).
			rules = append(rules, M{
				"domain_suffix": copyStrings(blockAbuseDomainSuffixes),
				"domain_regex":  copyStrings(blockAbuseDomainRegexes),
				"outbound":      "block",
			})
		}
		if len(rules) > 0 {
			if existing, ok := route["rules"].([]M); ok {
				route["rules"] = insertAfterPrivateBlocks(existing, rules)
			}
			if len(sets) > 0 {
				// rule_set lives under "route" in this sing-box
				// version, NOT at the top level — a top-level
				// entry is rejected by the option parser
				// ("unknown field rule_set") and the toggle would
				// silently fail to start (caught by the parse
				// test, 2026-11-27). Same placement as
				// mergeCustomSingbox's custom rule_sets
				// (route["rule_set"]).
				route["rule_set"] = sets
			}
		}
	}

	// Automatically enable rule_set caching (cache_file) when panel routes
	// reference geoip:/geosite: entries so that the downloaded .srs rule_set
	// files survive across process restarts.
	if kernel.NeedsGeoIP(nc.Routes) || kernel.NeedsGeoSite(nc.Routes) || kernel.NeedsGeoIPRules(nc.CustomRouteRules) || kernel.NeedsGeoSiteRules(nc.CustomRouteRules) {
		cfg["experimental"] = M{
			"cache_file": M{
				"enabled": true,
				"path":    filepath.Join(kcfg.ConfigDir, "cache.db"),
			},
		}
	}

	mergeCustomSingbox(cfg, kcfg)
	return cfg
}

// outboundConfigToSingbox converts a structured OutboundConfig (from the panel)
// into a sing-box outbound object. sing-box uses a flat layout where all
// protocol-specific fields sit at the top level alongside "type" and "tag".
func outboundConfigToSingbox(oc model.OutboundConfig) M {
	m := M{
		"type": oc.Protocol,
		"tag":  oc.Tag,
	}

	// Transform common protocol keys to sing-box native format
	// WireGuard: secret_key -> private_key; peers: endpoint -> address+port
	if oc.Protocol == "wireguard" {
		if sk, ok := oc.Settings["secret_key"]; ok {
			m["private_key"] = sk
		}
		if peers, ok := oc.Settings["peers"].([]any); ok {
			var wgPeers []M
			for _, p := range peers {
				if peerMap, ok := p.(map[string]any); ok {
					newPeer := M{}
					for k, v := range peerMap {
						if k == "endpoint" {
							if ep, ok := v.(string); ok {
								host, portStr, err := net.SplitHostPort(ep)
								if err == nil {
									newPeer["address"] = host
									port, _ := strconv.Atoi(portStr)
									newPeer["port"] = port
								} else {
									newPeer["address"] = ep
								}
							}
						} else {
							newPeer[k] = v
						}
					}
					wgPeers = append(wgPeers, newPeer)
				}
			}
			m["peers"] = wgPeers
		}

		// Copy any other top-level settings not handled above
		for k, v := range oc.Settings {
			if k != "secret_key" && k != "peers" {
				m[k] = v
			}
		}
	} else {
		for k, v := range oc.Settings {
			m[k] = v
		}
	}

	if oc.ProxyTag != "" {
		// sing-box chains outbounds through "detour"; it has no
		// "proxy_tag" field (that is the panel/xray spelling). Emitting
		// proxy_tag was silently ignored, sending the outbound direct
		// instead of through the intended chain proxy.
		m["detour"] = oc.ProxyTag
	}
	return m
}

func mergeRouteList(a, b []map[string]any) []map[string]any {
	res := make([]map[string]any, 0, len(a)+len(b))
	res = append(res, a...)
	res = append(res, b...)
	return res
}

// geoDataDir returns the directory holding geo data files: GeoDataDir
// when set, ConfigDir otherwise (the same defaulting Load applies).
func geoDataDir(kcfg config.KernelConfig) string {
	if kcfg.GeoDataDir != "" {
		return kcfg.GeoDataDir
	}
	return kcfg.ConfigDir
}

func buildRoutes(panelRoutes []model.RouteRule, customRules []model.CustomRouteRule, custom []map[string]any) M {
	var rules []M

	// Structured custom routes now take the highest priority for panel-managed overrides.
	for _, rule := range customRules {
		if rule.Disabled {
			continue
		}
		rules = append(rules, compileCustomRouteRule(rule)...)
	}

	// Standard blocks for private IPv4 and IPv6 ranges to prevent SSRF.
	// They must come BEFORE raw custom rules: sing-box matches the
	// first rule, so a raw rule placed earlier could route private
	// traffic to a proxy and bypass this block entirely (B16).
	// Structured custom rules above are panel-managed and validated,
	// so they intentionally keep their higher priority.
	rules = append(rules,
		M{
			"outbound": "block",
			"ip_cidr": []string{
				"10.0.0.0/8",
				"100.64.0.0/10",
				"127.0.0.0/8",
				"169.254.0.0/16",
				"172.16.0.0/12",
				"192.0.0.0/24",
				"192.168.0.0/16",
				"198.18.0.0/15",
			},
		},
		M{
			"outbound": "block",
			"ip_cidr": []string{
				"fc00::/7",
				"fe80::/10",
				"::1/128",
			},
		},
	)

	// Raw custom routes remain the escape hatch, but no longer outrank
	// the private-IP blocks (or structured rules). A raw rule for a
	// public destination still works; only the private-range bypass
	// is closed.
	for _, cr := range custom {
		rules = append(rules, M(cr))
	}

	for _, pr := range panelRoutes {
		rules = append(rules, compilePanelRouteRule(pr)...)
	}

	return M{
		"final": "direct",
		"rules": rules,
	}
}

func compilePanelRouteRule(pr model.RouteRule) []M {
	if len(pr.Match) == 0 {
		return nil
	}

	var domains, cidrs, geoips, geosites []string
	for _, item := range pr.Match {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		// geoip:/geosite: entries must keep their own rule fields. They
		// used to fall through to domain_suffix (e.g. "geoip:private"
		// became domain_suffix "geoip:private", which never matches),
		// silently breaking panel geo routing on the sing-box kernel.
		// The xray counterpart (xray/config.go compilePanelRouteRule)
		// already branches on these prefixes; mirror that here with
		// sing-box's native geoip/geosite rule fields.
		if v, ok := strings.CutPrefix(item, "geoip:"); ok {
			if v != "" {
				geoips = append(geoips, v)
			}
			continue
		}
		if v, ok := strings.CutPrefix(item, "geosite:"); ok {
			if v != "" {
				geosites = append(geosites, v)
			}
			continue
		}
		item = strings.TrimPrefix(item, "*.")
		if strings.Contains(item, "/") {
			cidrs = append(cidrs, item)
			continue
		}
		domains = append(domains, item)
	}

	outbound := "block"
	switch pr.Action {
	case "direct":
		outbound = "direct"
	case "dns":
		// A dns action with an explicit target routes there; without
		// one it must NOT reference the never-defined "dns-out"
		// outbound (sing-box rejects routes to unknown outbounds).
		// Fall back to "direct" — DNS traffic is not proxied by
		// default — and log it, mirroring the xray kernel's dns
		// fallback so both kernels agree.
		if pr.ActionValue != "" {
			outbound = pr.ActionValue
		} else {
			nlog.Core().Warn("sing-box: panel dns route without a target, routing direct instead of nonexistent dns-out")
			outbound = "direct"
		}
	case "proxy":
		if pr.ActionValue != "" {
			outbound = pr.ActionValue
		}
	}

	var compiled []M
	if len(domains) > 0 {
		compiled = append(compiled, M{
			"domain_suffix": copyStrings(domains),
			"outbound":      outbound,
		})
	}
	if len(cidrs) > 0 {
		compiled = append(compiled, M{
			"ip_cidr":  copyStrings(cidrs),
			"outbound": outbound,
		})
	}
	if len(geoips) > 0 {
		compiled = append(compiled, M{
			"geoip":    copyStrings(geoips),
			"outbound": outbound,
		})
	}
	if len(geosites) > 0 {
		compiled = append(compiled, M{
			"geosite":  copyStrings(geosites),
			"outbound": outbound,
		})
	}
	return compiled
}

func compileCustomRouteRule(rule model.CustomRouteRule) []M {
	if rule.Disabled {
		return nil
	}

	outbound := singboxOutboundForAction(rule.Action)
	var compiled []M

	if len(rule.Match.Domains) > 0 {
		compiled = append(compiled, M{
			"domain":   copyStrings(rule.Match.Domains),
			"outbound": outbound,
		})
	}
	if len(rule.Match.DomainSuffixes) > 0 {
		compiled = append(compiled, M{
			"domain_suffix": copyStrings(rule.Match.DomainSuffixes),
			"outbound":      outbound,
		})
	}
	if len(rule.Match.IPCIDRs) > 0 {
		compiled = append(compiled, M{
			"ip_cidr":  copyStrings(rule.Match.IPCIDRs),
			"outbound": outbound,
		})
	}
	if len(rule.Match.Ports) > 0 {
		ports, portRanges := splitPorts(rule.Match.Ports)
		entry := M{"outbound": outbound}
		if len(ports) > 0 {
			entry["port"] = ports
		}
		if len(portRanges) > 0 {
			entry["port_range"] = portRanges
		}
		compiled = append(compiled, entry)
	}
	if len(rule.Match.Networks) > 0 {
		compiled = append(compiled, M{
			"network":  copyStrings(rule.Match.Networks),
			"outbound": outbound,
		})
	}
	if len(rule.Match.SourceCIDRs) > 0 {
		compiled = append(compiled, M{
			"source_ip_cidr": copyStrings(rule.Match.SourceCIDRs),
			"outbound":       outbound,
		})
	}
	if len(rule.Match.SourcePorts) > 0 {
		ports, portRanges := splitPorts(rule.Match.SourcePorts)
		entry := M{"outbound": outbound}
		if len(ports) > 0 {
			entry["source_port"] = ports
		}
		if len(portRanges) > 0 {
			entry["source_port_range"] = portRanges
		}
		compiled = append(compiled, entry)
	}
	return compiled
}

func singboxOutboundForAction(action model.RouteAction) string {
	switch action.Type {
	case "direct":
		return "direct"
	case "route":
		if action.Target != "" {
			return action.Target
		}
		return "block"
	default:
		return "block"
	}
}

func splitPorts(values []string) ([]int, []string) {
	var ports []int
	var ranges []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if strings.ContainsAny(value, ":-") {
			ranges = append(ranges, strings.ReplaceAll(value, "-", ":"))
			continue
		}
		if port, err := strconv.Atoi(value); err == nil {
			ports = append(ports, port)
		}
	}
	return ports, ranges
}

func copyStrings(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

// privateBlockCIDRs is the exact set of CIDRs used by the generated
// private-IP blocks in buildRoutes. A rule counts as a private block
// only when its outbound is "block" and every ip_cidr entry is in
// this set.
var privateBlockCIDRs = map[string]struct{}{
	"10.0.0.0/8": {}, "100.64.0.0/10": {}, "127.0.0.0/8": {},
	"169.254.0.0/16": {}, "172.16.0.0/12": {}, "192.0.0.0/24": {},
	"192.168.0.0/16": {}, "198.18.0.0/15": {},
	"fc00::/7": {}, "fe80::/10": {}, "::1/128": {},
}

func isPrivateBlockRule(rule M) bool {
	if rule["outbound"] != "block" {
		return false
	}
	cidrs, ok := rule["ip_cidr"].([]string)
	if !ok || len(cidrs) == 0 {
		return false
	}
	for _, c := range cidrs {
		if _, ok := privateBlockCIDRs[c]; !ok {
			return false
		}
	}
	return true
}

// insertAfterPrivateBlocks splices custom rules right after the last
// private-IP block in existing, preserving their priority over panel
// rules. With no private blocks present it prepends, as before.
func insertAfterPrivateBlocks(existing []M, customRaw any) []M {
	custom := kernel.MergeAppendList(nil, customRaw)
	if len(custom) == 0 {
		return existing
	}
	insertAt := 0
	for i, rule := range existing {
		if isPrivateBlockRule(rule) {
			insertAt = i + 1
		}
	}
	out := make([]M, 0, len(existing)+len(custom))
	out = append(out, existing[:insertAt]...)
	out = append(out, custom...)
	out = append(out, existing[insertAt:]...)
	return out
}

func mergeCustomSingbox(cfg M, kcfg config.KernelConfig) {
	custom, err := kernel.LoadCustomConfig(kcfg.CustomConfig)
	if err != nil {
		nlog.Core().Error("failed to load custom sing-box config", "error", err)
		return
	}
	if custom == nil {
		return
	}

	// dns — custom replaces
	if v, ok := custom["dns"]; ok {
		cfg["dns"] = v
	}

	// experimental — custom replaces
	if v, ok := custom["experimental"]; ok {
		cfg["experimental"] = v
	}

	// outbounds — append custom entries
	if v, ok := custom["outbounds"]; ok {
		if existing, ok := cfg["outbounds"].([]M); ok {
			cfg["outbounds"] = kernel.MergeAppendList(existing, v)
		}
	}

	// endpoints (sing-box 1.11+ wireguard etc.) — append
	if v, ok := custom["endpoints"]; ok {
		if existing, ok := cfg["endpoints"].([]M); ok {
			cfg["endpoints"] = kernel.MergeAppendList(existing, v)
		} else {
			if items := kernel.MergeAppendList(nil, v); len(items) > 0 {
				cfg["endpoints"] = items
			}
		}
	}

	// route — merge sub-fields
	if customRoute, ok := custom["route"]; ok {
		if customRouteMap, ok := customRoute.(map[string]any); ok {
			mergeCustomSingboxRoute(cfg, customRouteMap)
		}
	}
}

func mergeCustomSingboxRoute(cfg M, customRoute map[string]any) {
	route, ok := cfg["route"].(M)
	if !ok {
		route = M{}
		cfg["route"] = route
	}

	// rules — custom rules inserted after the private-IP blocks but
	// before panel rules (B16). Prepending them before everything used
	// to let a raw file rule route private traffic to a proxy and
	// bypass the SSRF blocks entirely. If no private blocks are
	// present, this falls back to the old prepend behaviour.
	if v, ok := customRoute["rules"]; ok {
		if existing, ok := route["rules"].([]M); ok {
			route["rules"] = insertAfterPrivateBlocks(existing, v)
		}
	}

	// rule_set — custom rule_sets appended
	if v, ok := customRoute["rule_set"]; ok {
		if existing, ok := route["rule_set"].([]M); ok {
			route["rule_set"] = kernel.MergeAppendList(existing, v)
		} else {
			route["rule_set"] = kernel.MergeAppendList(nil, v)
		}
	}

	// final, auto_detect_interface, default_interface, etc. — custom overrides
	for k, v := range customRoute {
		if k == "rules" || k == "rule_set" {
			continue
		}
		route[k] = v
	}
}

func buildInbound(nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	// Honor a specifically configured listen address like the xray
	// kernel does. The Xboard panel, however, hardcodes listen_ip to
	// "0.0.0.0" for every node (ServerService), and that wildcard must
	// keep the historical dual-stack "::" bind: binding the literal
	// "0.0.0.0" silently drops IPv6 (regression shipped in v1.0.3).
	listen := "::"
	if nc.ListenIP != "" && nc.ListenIP != "0.0.0.0" {
		listen = nc.ListenIP
	}
	base := M{
		"tag":         nc.Protocol + "-in",
		"listen":      listen,
		"listen_port": nc.ServerPort,
	}

	switch nc.Protocol {
	case "shadowsocks":
		return buildShadowsocks(base, nc, users)
	case "vmess":
		return buildVMess(base, nc, users, tc)
	case "vless":
		return buildVLESS(base, nc, users, tc)
	case "trojan":
		return buildTrojan(base, nc, users, tc)
	case "hysteria":
		return buildHysteria(base, nc, users, tc)
	case "hysteria2":
		// Protocols() advertises "hysteria2", so a panel that sends
		// the literal string must yield a hysteria2 inbound instead of
		// nil (which buildConfig would silently drop, starting a node
		// with no inbound). Force Version 2 regardless of the panel's
		// Version field: the protocol name itself selects v2.
		nc2 := *nc
		nc2.Version = 2
		return buildHysteria(base, &nc2, users, tc)
	case "tuic":
		return buildTUIC(base, nc, users, tc)
	case "anytls":
		return buildAnyTLS(base, nc, users, tc)
	case "naive":
		return buildNaive(base, nc, users, tc)
	case "socks":
		return buildSocks(base, users)
	case "http":
		return buildHTTP(base, nc, users, tc)
	case "mieru":
		return buildMieru(base, nc, users)
	default:
		return nil
	}
}

func buildMieru(base M, nc *model.NodeSpec, users []model.UserSpec) M {
	base["type"] = "mieru"
	if nc.Transport != "" {
		base["transport"] = nc.Transport
	}
	if nc.TrafficPattern != "" {
		base["traffic_pattern"] = nc.TrafficPattern
	}

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"name":     u.UUID,
			"password": u.UUID,
		})
	}
	base["users"] = userList
	return base
}

type ss2022Config struct {
	method string
	size   int
}

var ss2022Methods = map[string]ss2022Config{
	"2022-blake3-aes-128-gcm":       {"2022-blake3-aes-128-gcm", 16},
	"2022-blake3-aes-256-gcm":       {"2022-blake3-aes-256-gcm", 32},
	"2022-blake3-chacha20-poly1305": {"2022-blake3-chacha20-poly1305", 32},
}

func buildShadowsocks(base M, nc *model.NodeSpec, users []model.UserSpec) M {
	base["type"] = "shadowsocks"
	base["method"] = nc.Cipher

	ss2022, isSS2022 := ss2022Methods[nc.Cipher]
	if isSS2022 {
		base["password"] = nc.ServerKey
	}

	userList := make([]M, len(users))
	var rawBuf []byte
	if isSS2022 {
		rawBuf = make([]byte, ss2022.size)
	}

	for i := range users {
		u := &users[i]
		user := M{
			"name":     u.UUID,
			"password": u.UUID,
		}

		if isSS2022 {
			// Reuse buffer and clear it to maintain SS2022 key integrity
			for j := range rawBuf {
				rawBuf[j] = 0
			}
			copy(rawBuf, u.UUID)
			user["password"] = base64.StdEncoding.EncodeToString(rawBuf)
		}
		userList[i] = user
	}
	base["users"] = userList

	if nc.Plugin != "" {
		nlog.Core().Warn("sing-box shadowsocks inbound does not support plugin, ignoring", "plugin", nc.Plugin)
	}

	return base
}

func buildVMess(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["type"] = "vmess"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"name":    u.UUID,
			"uuid":    u.UUID,
			"alterId": 0,
		})
	}
	base["users"] = userList

	applyTransport(base, nc)
	applyProxyProtocol(base, nc)
	applyMultiplex(base, nc)

	if nc.TLS == 1 {
		if tls := buildTLSConfig(nc, tc); tls != nil {
			base["tls"] = tls
		} else {
			nlog.Core().Warn("vmess TLS is enabled but no certificate is available; the inbound will run without TLS until cert_mode provides cert/key")
		}
	}

	return base
}

func buildVLESS(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	if nc.Decryption != "" && nc.Decryption != "none" {
		nlog.Core().Warn("sing-box does not support VLESS encryption (decryption), use xray kernel for this feature")
	}

	base["type"] = "vless"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		user := M{
			"name": u.UUID,
			"uuid": u.UUID,
		}
		if nc.Flow != "" {
			user["flow"] = nc.Flow
		}
		userList = append(userList, user)
	}
	base["users"] = userList

	applyTransport(base, nc)
	applyProxyProtocol(base, nc)
	applyMultiplex(base, nc)

	if nc.TLS == 1 {
		if tls := buildTLSConfig(nc, tc); tls != nil {
			base["tls"] = tls
		} else {
			nlog.Core().Warn("vless TLS is enabled but no certificate is available; the inbound will run without TLS until cert_mode provides cert/key")
		}
	} else if nc.TLS == 2 {
		base["tls"] = buildRealityConfig(nc)
	}

	return base
}

func buildTrojan(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["type"] = "trojan"

	userList := make([]M, len(users))
	for i := range users {
		u := &users[i]
		userList[i] = M{
			"name":     u.UUID,
			"password": u.UUID,
		}
	}
	base["users"] = userList

	applyTransport(base, nc)
	applyProxyProtocol(base, nc)
	applyMultiplex(base, nc)

	if nc.TLS == 1 {
		if tls := buildTLSConfig(nc, tc); tls != nil {
			base["tls"] = tls
		}
	} else if nc.TLS == 2 {
		base["tls"] = buildRealityConfig(nc)
	}

	// If still no TLS/Reality but cert paths exist, enable TLS (panel may omit tls=1).
	if _, ok := base["tls"]; !ok {
		if tls := buildTLSConfig(nc, tc); tls != nil {
			base["tls"] = tls
		}
	}

	if base["tls"] == nil {
		nlog.Core().Warn("trojan inbound has no TLS (no certificate paths and no Reality); sing-box may refuse to start until cert_mode provides cert/key or Reality is configured")
	}

	return base
}

func buildHysteria(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	if nc.Version == 2 {
		base["type"] = "hysteria2"

		userList := make([]M, 0, len(users))
		for _, u := range users {
			userList = append(userList, M{
				"name":     u.UUID,
				"password": u.UUID,
			})
		}
		base["users"] = userList

		if nc.Obfs != "" {
			base["obfs"] = M{
				"type":     nc.Obfs,
				"password": nc.ObfsPassword,
			}
		}
	} else {
		base["type"] = "hysteria"

		userList := make([]M, 0, len(users))
		for _, u := range users {
			userList = append(userList, M{
				"name":     u.UUID,
				"auth_str": u.UUID,
			})
		}
		base["users"] = userList
		base["up_mbps"] = nc.UpMbps
		base["down_mbps"] = nc.DownMbps

		if nc.Obfs != "" {
			base["obfs"] = nc.Obfs
		}
	}

	tls := buildTLSConfig(nc, tc)
	if tls == nil {
		nlog.Core().Warn("hysteria requires TLS certificate files on disk; configure cert_mode (self, file, http, dns, or content). Sing-box will not start this inbound without tls.")
		return base
	}
	// Hysteria/Hysteria2 uses QUIC and requires ALPN; default to h3 if not set.
	if _, ok := tls["alpn"]; !ok {
		tls["alpn"] = []string{"h3"}
	}
	base["tls"] = tls
	return base
}

func buildTUIC(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["type"] = "tuic"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"name":     u.UUID,
			"uuid":     u.UUID,
			"password": u.UUID,
		})
	}
	base["users"] = userList

	if nc.CongestionControl != "" {
		base["congestion_control"] = nc.CongestionControl
	}

	tls := buildTLSConfig(nc, tc)
	if tls == nil {
		nlog.Core().Warn("tuic requires TLS certificate files on disk; configure cert_mode (self, file, http, dns, or content). Sing-box will not start this inbound without tls.")
		return base
	}
	// TUIC requires ALPN for QUIC negotiation; default to h3 if not set by panel.
	if _, ok := tls["alpn"]; !ok {
		tls["alpn"] = []string{"h3"}
	}
	base["tls"] = tls
	return base
}

func buildAnyTLS(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["type"] = "anytls"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"name":     u.UUID,
			"password": u.UUID,
		})
	}
	base["users"] = userList

	if nc.PaddingScheme != "" {
		base["padding_scheme"] = nc.PaddingScheme
	}

	if tls := buildTLSConfig(nc, tc); tls != nil {
		base["tls"] = tls
	} else {
		nlog.Core().Warn("anytls requires TLS certificate files on disk; configure cert_mode (self, file, http, dns, or content). Sing-box will not start this inbound without tls.")
	}
	return base
}

func buildNaive(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["type"] = "naive"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"username": strconv.Itoa(u.ID),
			"password": u.UUID,
		})
	}
	base["users"] = userList

	if nc.TLS == 1 {
		if tls := buildTLSConfig(nc, tc); tls != nil {
			base["tls"] = tls
		}
	}
	return base
}

func buildSocks(base M, users []model.UserSpec) M {
	base["type"] = "socks"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"username": u.UUID,
			"password": u.UUID,
		})
	}
	base["users"] = userList
	return base
}

func buildHTTP(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["type"] = "http"

	userList := make([]M, 0, len(users))
	for _, u := range users {
		userList = append(userList, M{
			"username": u.UUID,
			"password": u.UUID,
		})
	}
	base["users"] = userList

	applyProxyProtocol(base, nc)
	if nc.TLS == 1 {
		if tls := buildTLSConfig(nc, tc); tls != nil {
			base["tls"] = tls
		}
	}
	return base
}

// singboxSupportedTransports lists the panel network values this kernel
// can actually build: the V2Ray transport types registered in the pinned
// sing-box fork (constant/v2ray.go: http, ws, quic, grpc, httpupgrade),
// plus "h2" (the panel spelling applyTransport maps to http) and the
// no-transport values "" / "tcp". Anything else (e.g. "kcp", which the
// panel offers for xray nodes) has no sing-box implementation and would
// otherwise be copied verbatim into transport.type, failing config load
// with an opaque error. The model layer's singboxUnsupportedTransports
// only lists xhttp/splithttp and only gates panel conversion, so this
// allowlist is the kernel-side backstop; Start/Reload enforce it.
var singboxSupportedTransports = map[string]bool{
	"":            true,
	"tcp":         true,
	"ws":          true,
	"http":        true,
	"h2":          true,
	"httpupgrade": true,
	"grpc":        true,
	"quic":        true,
}

// validateSingboxTransport rejects node configs whose transport the
// pinned sing-box fork cannot build, with an error that names the
// transport instead of a downstream config-load failure.
func validateSingboxTransport(nc *model.NodeSpec) error {
	if nc == nil {
		return nil
	}
	if !singboxSupportedTransports[nc.Network] {
		return fmt.Errorf("transport %q is not supported by the sing-box kernel; use the xray kernel for this node", nc.Network)
	}
	return nil
}

// wsHeadersWithHost merges a WS host field into a headers value under the
// unified priority rule shared with the xray kernel: an explicit Host
// header (matched case-insensitively) wins over the host field; the host
// field only supplies Host when headers carry none. A non-map headers
// value is passed through verbatim (the host field cannot be merged into
// it), and no headers/host at all yields nil so callers omit the key.
func wsHeadersWithHost(headersVal interface{}, hasHeaders bool, hostVal interface{}, hasHost bool) interface{} {
	if !hasHeaders {
		if !hasHost {
			return nil
		}
		return M{"Host": hostVal}
	}
	switch h := headersVal.(type) {
	case M: // M is an alias for map[string]interface{}, so this covers both.
		merged := make(M, len(h)+1)
		for k, v := range h {
			merged[k] = v
		}
		if hasHost {
			hasHostKey := false
			for k := range merged {
				if strings.EqualFold(k, "Host") {
					hasHostKey = true
					break
				}
			}
			if !hasHostKey {
				merged["Host"] = hostVal
			}
		}
		return merged
	default:
		return headersVal
	}
}

// tcpHTTPTransport builds a sing-box "http" transport from the panel's
// TCP+HTTP header config, or nil when there is none. The panel shape is
// header: {type: "http", request: {path: ["/"], method: "GET",
// headers: {...}, version: "1.1"}, response: {...}}.
//
//   - path is the first entry of the request.path array (the panel
//     shape); method passes through verbatim.
//   - host comes from request.headers["Host"] (case-insensitive), or
//     the top-level network_settings["host"] as a fallback. When
//     neither is set — the panel's headers are {} — the host key is
//     omitted entirely, so sing-box accepts any client Host (its
//     v2rayhttp server only rejects a Host when its host list is
//     non-empty and does not contain it). That is what keeps free-flow
//     usage working: the client may send any Host domain and the
//     server accepts it.
//   - the remaining request headers pass through (they become the
//     server's response headers; sing-box never validates them on
//     requests); Host is not left in them.
//   - the response block has no sing-box equivalent and is ignored.
func tcpHTTPTransport(nc *model.NodeSpec) M {
	if nc.NetworkSettings == nil {
		return nil
	}
	headerVal, ok := nc.NetworkSettings["header"]
	if !ok {
		return nil
	}
	header, ok := headerVal.(map[string]interface{})
	if !ok {
		return nil
	}
	if typ, _ := header["type"].(string); typ != "http" {
		return nil
	}
	reqVal, ok := header["request"]
	if !ok {
		return nil
	}
	req, ok := reqVal.(map[string]interface{})
	if !ok {
		return nil
	}

	transport := M{"type": "http"}

	// path: first entry of the request.path array (panel shape), or a
	// plain string if a panel ever sends one.
	if v, ok := req["path"]; ok {
		switch p := v.(type) {
		case string:
			if p != "" {
				transport["path"] = p
			}
		case []interface{}:
			for _, item := range p {
				if s, ok := item.(string); ok && s != "" {
					transport["path"] = s
					break
				}
			}
		}
	}
	if v, ok := req["method"].(string); ok && v != "" {
		transport["method"] = v
	}

	// headers: the request headers map, minus Host (Host is promoted
	// to the transport host field below).
	var headers map[string]interface{}
	if v, ok := req["headers"]; ok {
		if h, ok := v.(map[string]interface{}); ok {
			headers = h
		}
	}
	var hostVal interface{}
	var hasHost bool
	if headers != nil {
		for k, v := range headers {
			if strings.EqualFold(k, "Host") {
				hostVal, hasHost = v, true
			}
		}
	}
	if !hasHost {
		if v, ok := nc.NetworkSettings["host"]; ok {
			hostVal, hasHost = v, true
		}
	}
	if hasHost {
		switch h := hostVal.(type) {
		case string:
			if h != "" {
				transport["host"] = h
			}
		case []interface{}:
			hosts := make([]string, 0, len(h))
			for _, item := range h {
				if s, ok := item.(string); ok && s != "" {
					hosts = append(hosts, s)
				}
			}
			if len(hosts) > 0 {
				transport["host"] = hosts
			}
		}
	}
	if headers != nil {
		rest := make(M, len(headers))
		for k, v := range headers {
			if strings.EqualFold(k, "Host") {
				continue
			}
			rest[k] = v
		}
		if len(rest) > 0 {
			transport["headers"] = rest
		}
	}
	return transport
}

func applyTransport(base M, nc *model.NodeSpec) {
	if nc.Network == "" || nc.Network == "tcp" {
		// TCP+HTTP camouflage: the panel sends network "tcp" with
		// network_settings.header {type: "http", request, response}.
		// Without a transport the inbound runs bare TCP while the
		// client sends HTTP-wrapped data, so the handshake fails.
		// Only an http header gets a transport; plain TCP and any
		// other header type stay bare TCP as before.
		if httpTransport := tcpHTTPTransport(nc); httpTransport != nil {
			base["transport"] = httpTransport
		}
		return
	}

	transport := M{"type": nc.Network}

	if nc.NetworkSettings != nil {
		switch nc.Network {
		case "ws":
			if v, ok := nc.NetworkSettings["path"]; ok {
				transport["path"] = v
			}
			// WS host priority, unified with the xray kernel: an
			// explicit Host header in headers wins over the host
			// field; the host field only fills in a missing Host.
			// (Previously any headers value at all suppressed the
			// host field, even headers without a Host entry.)
			var headersVal, hostVal interface{}
			var hasHeaders, hasHost bool
			if v, ok := nc.NetworkSettings["headers"]; ok {
				headersVal, hasHeaders = v, true
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				hostVal, hasHost = v, true
			}
			if merged := wsHeadersWithHost(headersVal, hasHeaders, hostVal, hasHost); merged != nil {
				transport["headers"] = merged
			}
			if v, ok := nc.NetworkSettings["max_early_data"]; ok {
				transport["max_early_data"] = v
			}
			if v, ok := nc.NetworkSettings["early_data_header_name"]; ok {
				transport["early_data_header_name"] = v
			}
		case "grpc":
			if v, ok := nc.NetworkSettings["serviceName"]; ok {
				transport["service_name"] = v
			} else if v, ok := nc.NetworkSettings["service_name"]; ok {
				transport["service_name"] = v
			}
		case "httpupgrade":
			if v, ok := nc.NetworkSettings["path"]; ok {
				transport["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				transport["host"] = v
			}
		case "h2", "http":
			transport["type"] = "http"
			if v, ok := nc.NetworkSettings["path"]; ok {
				transport["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				transport["host"] = v
			}
		}
	}

	base["transport"] = transport
}

// buildTLSConfig returns sing-box inbound TLS options when certificate material
// is available. Returns nil if no TLS material is provided.
func buildTLSConfig(nc *model.NodeSpec, tc kernel.TLSCert) M {
	if !tc.HasCert() {
		return nil
	}

	t := M{"enabled": true}

	serverName := nc.ServerName
	if serverName == "" && nc.Host != "" {
		serverName = nc.Host
	}
	if serverName != "" {
		t["server_name"] = serverName
	}

	if nc.TLSSettings != nil {
		if sn, ok := nc.TLSSettings["server_name"]; ok && sn != "" {
			t["server_name"] = sn
		}
		if alpn, ok := nc.TLSSettings["alpn"]; ok {
			t["alpn"] = alpn
		}
		// ECH server-side: only key/key_path needed for inbound
		if ech := extractECHInbound(nc.TLSSettings); ech != nil {
			t["ech"] = ech
		}
	}

	t["certificate"] = []string{string(tc.CertPEM)}
	t["key"] = []string{string(tc.KeyPEM)}

	return t
}

func buildRealityConfig(nc *model.NodeSpec) M {
	tls := M{"enabled": true}
	if nc.TLSSettings == nil {
		return tls
	}

	reality := M{"enabled": true}
	var settings struct {
		PrivateKey string `mapstructure:"private_key"`
		ShortID    any    `mapstructure:"short_id"`
		Dest       string `mapstructure:"dest"`
		ServerName string `mapstructure:"server_name"`
		ServerPort int    `mapstructure:"server_port"`
	}

	decoderConfig := &mapstructure.DecoderConfig{
		Metadata:         nil,
		Result:           &settings,
		WeaklyTypedInput: true,
	}
	decoder, _ := mapstructure.NewDecoder(decoderConfig)
	_ = decoder.Decode(nc.TLSSettings)

	if settings.PrivateKey != "" {
		reality["private_key"] = settings.PrivateKey
	}

	switch v := settings.ShortID.(type) {
	case string:
		reality["short_id"] = []string{v}
	case []any:
		ids := make([]string, 0, len(v))
		for _, item := range v {
			ids = append(ids, fmt.Sprintf("%v", item))
		}
		reality["short_id"] = ids
	case []string:
		reality["short_id"] = v
	}

	dest := settings.Dest
	if dest == "" {
		dest = settings.ServerName
	}

	if dest != "" {
		handshake := M{"server": dest, "server_port": 443}
		if parts := strings.SplitN(dest, ":", 2); len(parts) == 2 {
			handshake["server"] = parts[0]
			if p, err := strconv.Atoi(parts[1]); err == nil {
				handshake["server_port"] = p
			}
		} else if settings.ServerPort > 0 {
			handshake["server_port"] = settings.ServerPort
		}
		reality["handshake"] = handshake
	}

	if settings.ServerName != "" {
		tls["server_name"] = settings.ServerName
	}

	tls["reality"] = reality
	return tls
}

func applyMultiplex(base M, nc *model.NodeSpec) {
	if nc.Multiplex == nil || !nc.Multiplex.Enabled {
		return
	}

	// The pinned sing-box fork's InboundMultiplexOptions defines only
	// enabled/padding/brutal: the tuning fields the panel model carries
	// (Protocol, MaxConnections, MinStreams, MaxStreams) exist solely on
	// OutboundMultiplexOptions (client side) — the server auto-negotiates
	// the mux protocol and has no connection/stream caps. Emitting them
	// here would also fail config parsing ("unknown field"), so they are
	// deliberately not forwarded.
	mux := M{
		"enabled": true,
	}
	if nc.Multiplex.Padding {
		mux["padding"] = true
	}

	if nc.Multiplex.Brutal != nil && nc.Multiplex.Brutal.Enabled {
		brutal := M{
			"enabled": true,
		}
		if nc.Multiplex.Brutal.UpMbps > 0 {
			brutal["up_mbps"] = nc.Multiplex.Brutal.UpMbps
		}
		if nc.Multiplex.Brutal.DownMbps > 0 {
			brutal["down_mbps"] = nc.Multiplex.Brutal.DownMbps
		}
		mux["brutal"] = brutal
	}

	base["multiplex"] = mux
}

func applyProxyProtocol(base M, nc *model.NodeSpec) {
	if !nc.GetProxyProtocol() {
		return
	}
	// ListenOptions.proxy_protocol in the pinned sing-box fork; mirrors
	// the xray kernel honoring the same panel setting via
	// sockopt.acceptProxyProtocol.
	base["proxy_protocol"] = true
}

// extractECHInbound extracts ECH config for sing-box server (inbound).
// sing-box InboundECHOptions needs: enabled, key (PEM array), key_path.
func extractECHInbound(tlsSettings map[string]interface{}) M {
	echRaw, ok := tlsSettings["ech"]
	if !ok {
		return nil
	}
	echMap, ok := echRaw.(map[string]interface{})
	if !ok {
		return nil
	}
	enabled, _ := echMap["enabled"].(bool)
	if !enabled {
		return nil
	}
	ech := M{"enabled": true}
	hasSource := false
	if key, _ := echMap["key"].(string); key != "" {
		ech["key"] = []string{key} // sing-box expects PEM as-is
		hasSource = true
	}
	if keyPath, _ := echMap["key_path"].(string); keyPath != "" {
		ech["key_path"] = keyPath
		hasSource = true
	}
	if !hasSource {
		nlog.Core().Warn("ECH enabled but no key or key_path provided")
	}
	return ech // let sing-box report a clear error if key is missing
}
