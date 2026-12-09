package xray

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/geodata"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// M is a shorthand for building JSON-like maps
type M = map[string]interface{}

// buildConfig returns an error for configurations that cannot yield a
// working inbound (e.g. hysteria v1, see buildHysteria) instead of
// silently producing a config with no inbound that would "start
// successfully" while accepting no connections.
func buildConfig(kcfg config.KernelConfig, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) (M, error) {
	var outbounds []M
	tags := make(map[string]bool)

	// Panel-defined custom outbounds (structured, converted to Xray native)
	for _, co := range nc.CustomOutbounds {
		outbounds = append(outbounds, outboundConfigToXray(co))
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

	// Add default outbounds only if not already defined (Issue #1: Panel priority)
	if !tags["direct"] {
		outbounds = append([]M{{"protocol": "freedom", "tag": "direct"}}, outbounds...)
	}
	if !tags["block"] {
		// block is often added after direct but before others for safety
		outbounds = append(outbounds, M{"protocol": "blackhole", "tag": "block"})
	}

	cfg := M{
		"log": M{
			"loglevel": xrayLogLevel(kcfg.LogLevel),
			"error":    "",
			"access":   "",
		},
		"stats": M{},
		"policy": M{
			"levels": M{
				"0": M{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
				},
			},
			"system": M{
				"statsInboundUplink":    true,
				"statsInboundDownlink":  true,
				"statsOutboundUplink":   true,
				"statsOutboundDownlink": true,
			},
		},
		"outbounds": outbounds,
	}

	inbound, err := buildInbound(nc, users, tc)
	if err != nil {
		return nil, err
	}
	// BT protocol matching needs content sniffing on the inbound: the
	// "protocol": ["bittorrent"] routing matcher only fires when xray
	// has sniffed the connection's protocol. Minimal shape only —
	// {"enabled": true} — no destOverride (would change where traffic
	// goes), no metadataOnly/routeOnly (would change routing behavior).
	// Verified against the pinned xray source:
	// infra/conf/xray.go SniffingConfig (json "enabled",
	// "destOverride", "domainsExcluded", "metadataOnly", "routeOnly")
	// attached to InboundDetourConfig via json:"sniffing". Off means no
	// sniffing key at all, so other protocols are untouched.
	if kcfg.BlockBTProto && inbound != nil {
		inbound["sniffing"] = M{"enabled": true}
	}
	if inbound != nil {
		cfg["inbounds"] = []M{inbound}
	} else {
		nlog.Core().Warn("xray: unsupported protocol, no inbound configured — node will not accept connections",
			"protocol", nc.Protocol,
			"supported", "vmess, vless, trojan, shadowsocks, hysteria, socks, http")
	}

	// Merge panel routes and static config routes
	cfg["routing"] = buildRouting(nc.Routes, nc.CustomRouteRules, mergeRouteList(nc.CustomRoutes, kcfg.CustomRoute))

	// Built-in route-block rules (v1.0.5 ads, v1.0.8 V2bX rules), spliced
	// once right after the private-IP block. See buildBlockRules.
	if blockRules := buildBlockRules(kcfg); len(blockRules) > 0 {
		if routing, ok := cfg["routing"].(M); ok {
			if rules, ok := routing["rules"].([]M); ok && len(rules) > 0 {
				out := make([]M, 0, len(rules)+len(blockRules))
				out = append(out, rules[0])
				out = append(out, blockRules...)
				out = append(out, rules[1:]...)
				routing["rules"] = out
			}
		}
	}

	mergeCustomXray(cfg, kcfg)
	return cfg, nil
}

// buildBlockRules collects the built-in route-block rules enabled in
// kcfg, in the order they are spliced after the private-IP block:
// ads first (preserves its v1.0.5 position), then bt-proto, pt-tracker,
// smtp, antivirus, competitor, abuse. All rules route to outboundTag
// "block". Geosite rules are gated on geosite.dat actually being
// present, so a failed download can never take the node down
// (2026-11-27 incident); the port and domain-literal rules need no
// data file. xray reads geosite.dat natively, so the geosite rules
// reference the categories directly.
func buildBlockRules(kcfg config.KernelConfig) []M {
	var rules []M
	geoReady := geodata.FileReady(geoDataDir(kcfg), "geosite.dat")

	if kcfg.BlockAds && geoReady {
		rules = append(rules, M{"type": "field", "domain": []string{"geosite:category-ads-all"}, "outboundTag": "block"})
	}
	if kcfg.BlockBTProto {
		rules = append(rules, M{"type": "field", "protocol": []string{"bittorrent"}, "outboundTag": "block"})
	}
	if kcfg.BlockPTTracker && geoReady {
		rules = append(rules, M{"type": "field", "domain": []string{"geosite:category-public-tracker", "geosite:category-pt", "geosite:category-ipfs"}, "outboundTag": "block"})
	}
	if kcfg.BlockSMTP {
		rules = append(rules, M{"type": "field", "port": 25, "outboundTag": "block"})
	}
	if kcfg.BlockAntivirus && geoReady {
		rules = append(rules, M{"type": "field", "domain": []string{"geosite:category-antivirus"}, "outboundTag": "block"})
	}
	if kcfg.BlockCompetitor && geoReady {
		rules = append(rules, M{"type": "field", "domain": []string{"geosite:category-vpnservices"}, "outboundTag": "block"})
	}
	if kcfg.BlockAbuse {
		// The two regexes are verbatim from V2bX (raw literals so the
		// backslashes reach xray unchanged).
		rules = append(rules, M{"type": "field", "domain": []string{
			"domain:xunlei.com",
			"domain:sandai.net",
			`regexp:(.*\.|)(laomoe|jiyou|ssss|lolicp|vv1234|0z|4321q|868123|ksweb|mm126)\.(com|cloud|fun|cn|gs|xyz|cc)`,
			`regexp:(flows|miaoko)\.(pages)\.(dev)`,
		}, "outboundTag": "block"})
	}
	return rules
}

// outboundConfigToXray converts a structured OutboundConfig (from the panel)
// into an Xray outbound object. Xray uses a nested layout where protocol-
// specific fields go inside a "settings" key, and chain proxying uses "proxySettings".
func outboundConfigToXray(oc model.OutboundConfig) M {
	m := M{
		"protocol": oc.Protocol,
		"tag":      oc.Tag,
	}
	if len(oc.Settings) > 0 {
		m["settings"] = oc.Settings
	}
	if oc.ProxyTag != "" {
		m["proxySettings"] = M{"tag": oc.ProxyTag}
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

// mergeCustomXray deep-merges a custom Xray config file into the generated config.
// Merge strategy (compatible with V2bX/XrayR custom DNS etc.):
//   - dns: custom replaces auto-generated
//   - outbounds: custom entries appended
//   - routing.rules: custom rules prepended (matched first)
//   - policy, api: custom deep-merges
//   - inbounds: NOT merged (panel-managed, authoritative)
func mergeCustomXray(cfg M, kcfg config.KernelConfig) {
	custom, err := kernel.LoadCustomConfig(kcfg.CustomConfig)
	if err != nil {
		nlog.Core().Error("failed to load custom xray config", "error", err)
		return
	}
	if custom == nil {
		return
	}

	// dns — custom replaces (same as V2bX DnsConfigPath)
	if v, ok := custom["dns"]; ok {
		cfg["dns"] = v
	}

	// outbounds — append custom entries
	if v, ok := custom["outbounds"]; ok {
		if existing, ok := cfg["outbounds"].([]M); ok {
			cfg["outbounds"] = kernel.MergeAppendList(existing, v)
		}
	}

	// routing — merge sub-fields
	if customRouting, ok := custom["routing"]; ok {
		if customRoutingMap, ok := customRouting.(map[string]any); ok {
			mergeCustomXrayRouting(cfg, customRoutingMap)
		}
	}

	// other top-level keys (policy, api, transport, etc.) — custom overrides,
	// but we protect auto-generated inbounds, stats, log, routing, outbounds
	protected := map[string]bool{
		"inbounds": true, "outbounds": true, "routing": true,
		"dns": true, "log": true, "stats": true, "policy": true,
	}
	for k, v := range custom {
		if !protected[k] {
			cfg[k] = v
		}
	}
}

func mergeCustomXrayRouting(cfg M, customRouting map[string]any) {
	routing, ok := cfg["routing"].(M)
	if !ok {
		routing = M{}
		cfg["routing"] = routing
	}

	// rules — custom rules prepended (so they match before panel rules)
	if v, ok := customRouting["rules"]; ok {
		if existing, ok := routing["rules"].([]M); ok {
			routing["rules"] = kernel.MergePrependList(existing, v)
		}
	}

	// domainStrategy, balancers, etc. — custom overrides
	for k, v := range customRouting {
		if k == "rules" {
			continue
		}
		routing[k] = v
	}
}

func xrayLogLevel(singboxLevel string) string {
	switch singboxLevel {
	case "trace", "debug":
		return "debug"
	case "info":
		return "info"
	case "warn":
		return "warning"
	case "error":
		return "error"
	case "fatal", "panic":
		return "error"
	default:
		return "warning"
	}
}

func buildInbound(nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) (M, error) {
	listenAddr := "::"
	if nc.ListenIP != "" {
		listenAddr = nc.ListenIP
	}
	base := M{
		"tag":      nc.Protocol + "-in",
		"listen":   listenAddr,
		"port":     nc.ServerPort,
		"protocol": nc.Protocol,
		"streamSettings": M{
			"sockopt": M{
				"reusePort": true,
			},
		},
	}

	switch nc.Protocol {
	case "vmess":
		return buildVMess(base, nc, users, tc), nil
	case "vless":
		return buildVLESS(base, nc, users, tc), nil
	case "trojan":
		return buildTrojan(base, nc, users, tc), nil
	case "shadowsocks":
		return buildShadowsocks(base, nc, users)
	case "socks":
		return buildSocks(base, users), nil
	case "http":
		return buildHTTP(base, nc, users, tc), nil
	case "hysteria":
		return buildHysteria(base, nc, users, tc)
	case "hysteria2":
		// Mirror the sing-box kernel: the literal protocol name selects
		// v2 regardless of the panel's Version field.
		nc2 := *nc
		nc2.Version = 2
		return buildHysteria(base, &nc2, users, tc)
	default:
		return nil, nil
	}
}

// userEmail returns the stats-tracking email for a user.
// Format: "user@<id>" so we can parse back the user ID from stats counters.
func userEmail(userID int) string {
	return fmt.Sprintf("user@%d", userID)
}

func buildVMess(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"id":      u.UUID,
			"alterId": 0,
			"email":   userEmail(u.ID),
		})
	}
	base["settings"] = M{"clients": clients}

	applyStreamSettings(base, nc, tc)
	return base
}

func buildVLESS(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	clients := make([]M, 0, len(users))
	for _, u := range users {
		client := M{
			"id":    u.UUID,
			"email": userEmail(u.ID),
		}
		if nc.Flow != "" {
			client["flow"] = nc.Flow
		}
		clients = append(clients, client)
	}
	decryption := "none"
	if nc.Decryption != "" {
		decryption = nc.Decryption
	}
	base["settings"] = M{
		"clients":    clients,
		"decryption": decryption,
	}

	applyStreamSettings(base, nc, tc)
	return base
}

func buildTrojan(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	clients := make([]M, len(users))
	for i := range users {
		u := &users[i]
		clients[i] = M{
			"password": u.UUID,
			"email":    userEmail(u.ID),
		}
	}
	base["settings"] = M{"clients": clients}

	applyStreamSettings(base, nc, tc)

	// Trojan requires TLS or Reality to be enabled.
	// If the panel didn't explicitly set TLS=1 or TLS=2, but we have certs,
	// we should enable a default TLS config to ensure the inbound can start.
	// This must NOT mutate the caller's *NodeSpec (the old code set
	// nc.TLS = 1 on the shared spec, leaking the forced value into later
	// builds and hash computations): work on a local copy instead.
	ss, _ := base["streamSettings"].(M)
	if security, ok := ss["security"].(string); !ok || (security != "tls" && security != "reality") {
		ncCopy := *nc
		ncCopy.TLS = 1 // Force internal state to trigger TLS build in applyStreamSettings
		applyStreamSettings(base, &ncCopy, tc)
	}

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

// ss2022UserKey derives the per-user key for SS2022 multi-user mode from
// a user's UUID: the UUID bytes zero-padded (or truncated) to the method's
// key size, base64-encoded. xray-core feeds this string verbatim into its
// password table both for config-built clients ("password") and for
// hot-added users (ss2022.MemoryAccount.Key via toMemoryUser), so the two
// paths MUST use this one derivation — a hot-added user whose key differs
// from the config-derived one can never authenticate.
func ss2022UserKey(uuid string, size int) string {
	raw := make([]byte, size)
	copy(raw, uuid)
	return base64.StdEncoding.EncodeToString(raw)
}

func buildShadowsocks(base M, nc *model.NodeSpec, users []model.UserSpec) (M, error) {
	ss2022, isSS2022 := ss2022Methods[nc.Cipher]

	if isSS2022 && nc.Cipher == "2022-blake3-chacha20-poly1305" && len(users) > 0 {
		// xray-core rejects this combination at config load with an
		// opaque error; fail here instead with the actual reason.
		// With zero users the node runs in single-user (server-key-only)
		// mode, which xray does support for this method.
		return nil, fmt.Errorf("xray: shadowsocks method %q cannot serve per-user clients: xray-core only supports 2022-blake3-aes-*-gcm methods for multi-user mode; use a blake3-aes method or remove all users", nc.Cipher)
	}

	clients := make([]M, 0, len(users))

	if isSS2022 {
		// SS2022: server key at top level, per-user key must be Base64 of fixed-length raw bytes.
		// Only blake3-aes-* supports multi-user in Xray; chacha20 variant is single-user only.
		for i := range users {
			u := &users[i]
			clients = append(clients, M{
				"password": ss2022UserKey(u.UUID, ss2022.size),
				"email":    userEmail(u.ID),
			})
		}
		base["settings"] = M{
			"method":   nc.Cipher,
			"password": nc.ServerKey,
			"clients":  clients,
			"network":  "tcp,udp",
		}
	} else {
		// Traditional ciphers: multi-user via clients array.
		// Each entry must carry its own "method" field for Xray to parse correctly.
		for i := range users {
			u := &users[i]
			clients = append(clients, M{
				"method":   nc.Cipher,
				"password": u.UUID,
				"email":    userEmail(u.ID),
			})
		}
		base["settings"] = M{
			"method":  nc.Cipher,
			"clients": clients,
			"network": "tcp,udp",
		}
	}
	return base, nil
}

func buildSocks(base M, users []model.UserSpec) M {
	base["protocol"] = "socks"
	accounts := make([]M, 0, len(users))
	for _, u := range users {
		accounts = append(accounts, M{
			"user":  u.UUID,
			"pass":  u.UUID,
			"email": userEmail(u.ID),
		})
	}
	base["settings"] = M{
		"auth":     "password",
		"accounts": accounts,
		"udp":      true,
	}
	return base
}

func buildHTTP(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) M {
	base["protocol"] = "http"
	accounts := make([]M, 0, len(users))
	for _, u := range users {
		accounts = append(accounts, M{
			"user":  u.UUID,
			"pass":  u.UUID,
			"email": userEmail(u.ID),
		})
	}
	base["settings"] = M{
		"accounts": accounts,
	}

	if nc.TLS == 1 {
		applyStreamSettings(base, nc, tc)
	}
	return base
}

// buildHysteria creates a Hysteria v2 inbound for xray-core.
func buildHysteria(base M, nc *model.NodeSpec, users []model.UserSpec, tc kernel.TLSCert) (M, error) {
	if nc.Version != 2 {
		// Hysteria v1 must fail loudly: the old Warn + nil return let
		// buildConfig produce a config with no inbound, and Start then
		// reported success for a node accepting no connections.
		return nil, fmt.Errorf("xray: hysteria v1 is not supported, use hysteria v2 (Version=2)")
	}

	clients := make([]M, 0, len(users))
	for _, u := range users {
		clients = append(clients, M{
			"auth":  u.UUID,
			"email": userEmail(u.ID),
		})
	}
	base["settings"] = M{"clients": clients}

	ss := M{
		"network": "hysteria",
		"hysteriaSettings": M{
			"version":        nc.Version,
			"udpIdleTimeout": 60,
		},
	}

	if nc.UpMbps > 0 || nc.DownMbps > 0 {
		quicParams := M{}
		if nc.UpMbps > 0 {
			quicParams["brutalUp"] = fmt.Sprintf("%d mbps", nc.UpMbps)
		}
		if nc.DownMbps > 0 {
			quicParams["brutalDown"] = fmt.Sprintf("%d mbps", nc.DownMbps)
		}
		ss["finalMask"] = M{
			"quicParams": quicParams,
		}
	}

	if tc.HasCert() {
		ss["security"] = "tls"
		tlsCert := M{
			"certificate": []string{string(tc.CertPEM)},
			"key":         []string{string(tc.KeyPEM)},
		}
		ss["tlsSettings"] = M{
			"certificates": []M{tlsCert},
			"alpn":         []string{"h3"},
		}
	} else {
		nlog.Core().Warn("hysteria requires TLS certificate files; configure cert_mode (self, file, http, dns, or content)")
	}

	if nc.GetProxyProtocol() {
		ss["sockopt"] = M{"acceptProxyProtocol": true}
	}

	base["streamSettings"] = ss
	return base, nil
}

// tcpHTTPHeader extracts the panel's TCP+HTTP header config for
// xray's tcpSettings, or nil when there is none. The panel shape is
// header: {type: "http", request: {path: ["/"], method: "GET",
// headers: {...}, version: "1.1"}, response: {...}}, which already
// matches xray's infra/conf shape, so it is passed through as-is
// (request + response). A copy is returned so the caller's
// NetworkSettings is never mutated; a headers value that is an empty
// array (PHP's [] for an empty object) is dropped so xray's
// map-typed headers field never sees [] where it expects {}.
func tcpHTTPHeader(nc *model.NodeSpec) M {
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
	out := make(M, len(header))
	for k, v := range header {
		switch k {
		case "request", "response":
			if sec, ok := v.(map[string]interface{}); ok {
				out[k] = tcpHTTPHeaderSection(sec)
			} else {
				out[k] = v
			}
		default:
			out[k] = v
		}
	}
	return out
}

// tcpHTTPHeaderSection copies one header section (request/response),
// dropping a headers value that is an empty array (PHP's [] for an
// empty object) so xray's map-typed headers field never sees [].
func tcpHTTPHeaderSection(in map[string]interface{}) M {
	out := make(M, len(in))
	for k, v := range in {
		if k == "headers" {
			if arr, ok := v.([]interface{}); ok && len(arr) == 0 {
				continue
			}
		}
		out[k] = v
	}
	return out
}

func applyStreamSettings(base M, nc *model.NodeSpec, tc kernel.TLSCert) {
	ss := M{}

	// Network / transport
	network := nc.Network
	if network == "" {
		network = "tcp"
	}
	ss["network"] = network

	switch network {
	case "ws":
		wsSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				wsSettings["path"] = v
			}
			headers := M{}
			if v, ok := nc.NetworkSettings["headers"]; ok {
				if headersMap, ok := v.(map[string]interface{}); ok {
					for k, val := range headersMap {
						headers[k] = val
					}
				}
			}
			// WS host priority, unified with the sing-box kernel: an
			// explicit Host header wins over the host field; the host
			// field only fills in a missing Host. (Previously the host
			// field unconditionally overwrote headers' Host.)
			if v, ok := nc.NetworkSettings["host"]; ok {
				hasHostKey := false
				for k := range headers {
					if strings.EqualFold(k, "Host") {
						hasHostKey = true
						break
					}
				}
				if !hasHostKey {
					headers["Host"] = v
				}
			}
			if len(headers) > 0 {
				wsSettings["headers"] = headers
			}
		}
		ss["wsSettings"] = wsSettings

	case "grpc":
		grpcSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["serviceName"]; ok {
				grpcSettings["serviceName"] = v
			} else if v, ok := nc.NetworkSettings["service_name"]; ok {
				grpcSettings["serviceName"] = v
			}
		}
		ss["grpcSettings"] = grpcSettings

	case "httpupgrade":
		huSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				huSettings["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				huSettings["host"] = v
			}
		}
		ss["httpupgradeSettings"] = huSettings

	case "h2", "http":
		ss["network"] = "h2"
		h2Settings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				h2Settings["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				h2Settings["host"] = []interface{}{v}
			}
		}
		ss["httpSettings"] = h2Settings

	case "xhttp", "splithttp":
		ss["network"] = "xhttp"
		xhttpSettings := M{}
		if nc.NetworkSettings != nil {
			if v, ok := nc.NetworkSettings["path"]; ok {
				xhttpSettings["path"] = v
			}
			if v, ok := nc.NetworkSettings["host"]; ok {
				xhttpSettings["host"] = v
			}
			if v, ok := nc.NetworkSettings["mode"]; ok {
				xhttpSettings["mode"] = v
			}
			if v, ok := nc.NetworkSettings["extra"]; ok {
				// PHP sends empty arrays [] instead of {} for empty objects;
				// xray rejects [] for fields that expect objects (e.g. sockopt, tlsSettings).
				// Recursively strip empty arrays from the extra map before passing to xray.
				// Some panels deliver extra as a JSON-encoded string rather
				// than an object; parse it instead of silently dropping it.
				var extraMap map[string]interface{}
				switch val := v.(type) {
				case map[string]interface{}:
					extraMap = val
				case string:
					var parsed map[string]interface{}
					if err := json.Unmarshal([]byte(val), &parsed); err == nil {
						extraMap = parsed
					}
				}
				if len(extraMap) > 0 {
					sanitizeEmptyArrays(extraMap)
					xhttpSettings["extra"] = extraMap
				}
			}
		}
		ss["xhttpSettings"] = xhttpSettings

	case "tcp":
		// TCP+HTTP camouflage: the panel sends network "tcp" with
		// network_settings.header {type: "http", request, response}.
		// Without tcpSettings the inbound runs bare TCP while the
		// client sends HTTP-wrapped data, so the handshake fails.
		// The panel header is already in xray's infra/conf shape
		// (request: version/method/path/headers, response:
		// version/status/reason), so it is passed through; empty
		// arrays (PHP's [] for empty objects) are stripped the same
		// way the xhttp branch does. Only an http header gets
		// settings; plain TCP and any other header type stay bare
		// TCP. Xray's server check is path-only and never validates
		// Host, so an empty headers map keeps free-flow working:
		// the client may send any Host domain.
		if header := tcpHTTPHeader(nc); header != nil {
			ss["tcpSettings"] = M{"header": header}
		}
	}

	// TLS
	if nc.TLS == 1 {
		tlsSettings := M{}
		serverName := nc.ServerName
		if serverName == "" && nc.Host != "" {
			serverName = nc.Host
		}
		if serverName != "" {
			tlsSettings["serverName"] = serverName
		}
		if nc.TLSSettings != nil {
			if sn, ok := nc.TLSSettings["server_name"]; ok && sn != "" {
				tlsSettings["serverName"] = sn
			}
			// ECH server-side: extract key from tls_settings.ech
			if echKeys := extractECHServerKeys(nc.TLSSettings); echKeys != "" {
				tlsSettings["echServerKeys"] = echKeys
			}
		}
		if tc.HasCert() {
			tlsCert := M{
				"certificate": []string{string(tc.CertPEM)},
				"key":         []string{string(tc.KeyPEM)},
			}
			tlsSettings["certificates"] = []M{tlsCert}
		} else {
			// Fallback placeholder for auto-TLS environments.
			// Xray allows empty certificates array in more cases than sing-box,
			// but providing a placeholder helps documentation.
		}
		ss["security"] = "tls"
		ss["tlsSettings"] = tlsSettings
	} else if nc.TLS == 2 {
		ss["security"] = "reality"
		ss["realitySettings"] = buildRealitySettings(nc)
	}

	// Proxy Protocol
	if nc.GetProxyProtocol() {
		sockopt, ok := base["streamSettings"].(M)["sockopt"].(M)
		if !ok {
			sockopt = M{}
		}
		sockopt["acceptProxyProtocol"] = true
		ss["sockopt"] = sockopt
	}

	base["streamSettings"] = ss
}

func buildRealitySettings(nc *model.NodeSpec) M {
	reality := M{"show": false}

	if nc.TLSSettings == nil {
		return reality
	}

	if pk, ok := nc.TLSSettings["private_key"]; ok {
		reality["privateKey"] = pk
	}
	if sid, ok := nc.TLSSettings["short_id"]; ok {
		switch v := sid.(type) {
		case string:
			reality["shortIds"] = []string{v}
		case []interface{}:
			ids := make([]string, 0, len(v))
			for _, item := range v {
				ids = append(ids, fmt.Sprintf("%v", item))
			}
			reality["shortIds"] = ids
		}
	}

	if dest, ok := nc.TLSSettings["dest"]; ok {
		destStr := fmt.Sprintf("%v", dest)
		reality["dest"] = destStr
	}
	if sn, ok := nc.TLSSettings["server_name"]; ok {
		reality["serverNames"] = []string{fmt.Sprintf("%v", sn)}
		if _, exists := reality["dest"]; !exists {
			reality["dest"] = fmt.Sprintf("%v:443", sn)
		}
	}

	return reality
}

func buildRouting(rules []model.RouteRule, customRouteRules []model.CustomRouteRule, customRules []map[string]any) M {
	var xrayRules []M

	// Private-segment block FIRST, ahead of structured, raw, and panel
	// rules alike. Xray matches the first rule, so any rule placed
	// before this block could route private traffic to a proxy and
	// bypass the SSRF block (the sing-box B16 issue). Policy choice,
	// stated explicitly: a structured custom rule that covers a private
	// CIDR is shadowed by this block rather than explicitly rejected —
	// buildRouting has no error channel to reject with, and blocking
	// private destinations is the safe outcome either way. This is
	// stricter than sing-box, where validated structured rules keep
	// priority above the private blocks.
	xrayRules = append(xrayRules, M{
		"type": "field",
		"ip": []string{
			"10.0.0.0/8",
			"100.64.0.0/10",
			"127.0.0.0/8",
			"169.254.0.0/16",
			"172.16.0.0/12",
			"192.0.0.0/24",
			"192.168.0.0/16",
			"198.18.0.0/15",
			"fc00::/7",
			"fe80::/10",
			"::1/128",
		},
		"outboundTag": "block",
	})

	// Structured custom routes (panel-managed) come next.
	for _, rule := range customRouteRules {
		if rule.Disabled {
			continue
		}
		xrayRules = append(xrayRules, compileCustomRouteRule(rule)...)
	}

	// Raw custom routes remain the escape hatch, but no longer outrank
	// the private block or structured rules.
	for _, cr := range customRules {
		xrayRules = append(xrayRules, M(cr))
	}

	for _, rule := range rules {
		xrayRules = append(xrayRules, compilePanelRouteRule(rule)...)
	}

	return M{
		"domainStrategy": "AsIs",
		"rules":          xrayRules,
	}
}

func compilePanelRouteRule(rule model.RouteRule) []M {
	if len(rule.Match) == 0 {
		return nil
	}
	match := model.RouteMatch{}
	for _, item := range rule.Match {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.HasPrefix(item, "geoip:") || strings.Contains(item, "/") {
			match.IPCIDRs = append(match.IPCIDRs, item)
			continue
		}
		if strings.HasPrefix(item, "geosite:") {
			match.Domains = append(match.Domains, item)
			continue
		}
		match.DomainSuffixes = append(match.DomainSuffixes, strings.TrimPrefix(item, "*."))
	}
	action := model.RouteAction{Type: "block"}
	switch rule.Action {
	case "direct":
		action.Type = "direct"
	case "proxy":
		action.Type = "route"
		action.Target = rule.ActionValue
	case "dns":
		// Handle dns explicitly instead of falling through to block:
		// an explicit target routes there; without one, route direct
		// (DNS traffic is not proxied by default) and log it, mirroring
		// the sing-box kernel's dns fallback so both kernels agree.
		// There is no panel-defined dns outbound to reference.
		if rule.ActionValue != "" {
			action.Type = "route"
			action.Target = rule.ActionValue
		} else {
			nlog.Core().Warn("xray: panel dns route without a target, routing direct")
			action.Type = "direct"
		}
	}
	return compileCustomRouteRule(model.CustomRouteRule{Match: match, Action: action})
}

func compileCustomRouteRule(rule model.CustomRouteRule) []M {
	outbound := xrayOutboundForAction(rule.Action)
	var compiled []M

	if len(rule.Match.Domains) > 0 || len(rule.Match.DomainSuffixes) > 0 {
		domains := make([]string, 0, len(rule.Match.Domains)+len(rule.Match.DomainSuffixes))
		for _, value := range rule.Match.Domains {
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			domains = append(domains, value)
		}
		for _, value := range rule.Match.DomainSuffixes {
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			domains = append(domains, "domain:"+value)
		}
		if len(domains) > 0 {
			compiled = append(compiled, M{
				"type":        "field",
				"domain":      domains,
				"outboundTag": outbound,
			})
		}
	}
	if len(rule.Match.IPCIDRs) > 0 {
		compiled = append(compiled, M{
			"type":        "field",
			"ip":          copyStrings(rule.Match.IPCIDRs),
			"outboundTag": outbound,
		})
	}
	if len(rule.Match.Ports) > 0 {
		compiled = append(compiled, M{
			"type":        "field",
			"port":        strings.Join(rule.Match.Ports, ","),
			"outboundTag": outbound,
		})
	}
	if len(rule.Match.Networks) > 0 {
		compiled = append(compiled, M{
			"type":        "field",
			"network":     strings.Join(rule.Match.Networks, ","),
			"outboundTag": outbound,
		})
	}
	if len(rule.Match.SourceCIDRs) > 0 {
		compiled = append(compiled, M{
			"type":        "field",
			"source":      copyStrings(rule.Match.SourceCIDRs),
			"outboundTag": outbound,
		})
	}
	if len(rule.Match.SourcePorts) > 0 {
		compiled = append(compiled, M{
			"type":        "field",
			"sourcePort":  strings.Join(rule.Match.SourcePorts, ","),
			"outboundTag": outbound,
		})
	}
	return compiled
}

func xrayOutboundForAction(action model.RouteAction) string {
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

func copyStrings(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}

// sanitizeEmptyArrays recursively removes empty slices from a map.
// PHP encodes empty objects as [] instead of {}; xray-core rejects []
// for fields that expect struct types (e.g. sockopt, tlsSettings).
func sanitizeEmptyArrays(m map[string]interface{}) {
	for k, v := range m {
		switch val := v.(type) {
		case []interface{}:
			if len(val) == 0 {
				delete(m, k)
			}
		case map[string]interface{}:
			sanitizeEmptyArrays(val)
		}
	}
}

// extractECHServerKeys extracts the ECH private key from tls_settings.ech
// and converts it from PEM to base64 for xray-core's echServerKeys field.
func extractECHServerKeys(tlsSettings map[string]interface{}) string {
	echRaw, ok := tlsSettings["ech"]
	if !ok {
		return ""
	}
	echMap, ok := echRaw.(map[string]interface{})
	if !ok {
		return ""
	}
	enabled, _ := echMap["enabled"].(bool)
	if !enabled {
		return ""
	}

	// Try inline key first, then key_path
	var pemData []byte
	if key, _ := echMap["key"].(string); key != "" {
		pemData = []byte(key)
	} else if keyPath, _ := echMap["key_path"].(string); keyPath != "" {
		data, err := os.ReadFile(keyPath)
		if err != nil {
			nlog.Core().Warn("ECH enabled but key_path read failed", "error", err)
			return ""
		}
		pemData = data
	} else {
		nlog.Core().Warn("ECH enabled but no key or key_path provided")
		return ""
	}

	return echPEMToBase64(pemData)
}

// echPEMToBase64 parses an "ECH KEYS" PEM block and returns base64 of the raw bytes.
// If the input is not valid PEM or has the wrong type, it returns empty string.
func echPEMToBase64(data []byte) string {
	trimmed := strings.TrimSpace(string(data))
	if !strings.Contains(trimmed, "-----") {
		// Assume already raw base64
		return trimmed
	}
	block, _ := pem.Decode(data)
	if block == nil {
		nlog.Core().Warn("ECH key: invalid PEM data")
		return ""
	}
	if block.Type != "ECH KEYS" {
		nlog.Core().Warn("ECH key: unexpected PEM type", "expected", "ECH KEYS", "got", block.Type)
		return ""
	}
	return base64.StdEncoding.EncodeToString(block.Bytes)
}
