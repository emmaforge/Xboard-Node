package xray

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/infra/conf/serial"
	"google.golang.org/protobuf/proto"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

var testKernelCfg = config.KernelConfig{
	Type:     "xray",
	LogLevel: "warn",
}

var testUsersPanel = []panel.User{
	{ID: 1, UUID: "279d4f89-3a2c-488d-a67c-2d39a72acdde"},
	{ID: 5, UUID: "4d5965c8-a60c-452a-a943-af83ec0bb0db"},
}

var testUsers = model.UserSpecsFromPanel(testUsersPanel)

func testNodeSpec(nc *panel.NodeConfig) *model.NodeSpec { return model.NodeSpecFromPanel(nc) }

func testRouteRules(r []panel.RouteRule) []model.RouteRule {
	if r == nil {
		return nil
	}
	return model.NodeSpecFromPanel(&panel.NodeConfig{Routes: r}).Routes
}

func TestBuildConfig_OutboundPriority(t *testing.T) {
	kcfg := config.KernelConfig{
		LogLevel: "info",
		CustomOutbound: []map[string]any{
			{"tag": "block", "protocol": "dns"}, // Local static override
		},
	}
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
		CustomOutbounds: []panel.OutboundConfig{
			{Tag: "direct", Protocol: "socks", Settings: map[string]any{"address": "1.2.3.4"}}, // Panel override
		},
	}

	cfg, err := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	if err != nil {

		t.Fatalf("buildConfig() error = %v", err)

	}
	outbounds := cfg["outbounds"].([]M)

	// Since we overrode both 'direct' and 'block', the result should contain
	// exactly these two custom outbounds, without auto-generated defaults.
	if len(outbounds) != 2 {
		t.Errorf("outbounds: got %d, want 2", len(outbounds))
	}

	foundDirect := false
	foundBlock := false

	for _, o := range outbounds {
		tag := o["tag"].(string)
		if tag == "direct" {
			foundDirect = true
			if o["protocol"] != "socks" {
				t.Errorf("expected 'direct' protocol to be 'socks' (panel priority), got %v", o["protocol"])
			}
		}
		if tag == "block" {
			foundBlock = true
			if o["protocol"] != "dns" {
				t.Errorf("expected 'block' protocol to be 'dns' (static config priority), got %v", o["protocol"])
			}
		}
	}

	if !foundDirect || !foundBlock {
		t.Errorf("missing outbounds: direct=%v, block=%v", foundDirect, foundBlock)
	}
}

func TestBuildConfig_AllProtocols_ValidJSON(t *testing.T) {
	protocols := []struct {
		name string
		nc   panel.NodeConfig
	}{
		{
			name: "vmess",
			nc: panel.NodeConfig{
				Protocol:   "vmess",
				ServerPort: 10086,
				Network:    "ws",
				TLS:        1,
				NetworkSettings: map[string]interface{}{
					"path": "/vmess",
					"host": "example.com",
				},
			},
		},
		{
			name: "vless",
			nc: panel.NodeConfig{
				Protocol:   "vless",
				ServerPort: 443,
				Network:    "tcp",
				TLS:        2,
				Flow:       "xtls-rprx-vision",
				TLSSettings: map[string]interface{}{
					"private_key": "test-pk",
					"short_id":    "abcd",
					"server_name": "www.example.com",
					"dest":        "www.example.com:443",
				},
			},
		},
		{
			name: "trojan",
			nc: panel.NodeConfig{
				Protocol:   "trojan",
				ServerPort: 443,
				Network:    "grpc",
				TLS:        1,
				ServerName: "example.com",
				NetworkSettings: map[string]interface{}{
					"service_name": "trojan-grpc",
				},
			},
		},
		{
			name: "shadowsocks-aes",
			nc: panel.NodeConfig{
				Protocol:   "shadowsocks",
				ServerPort: 8388,
				Cipher:     "aes-128-gcm",
			},
		},
		{
			name: "shadowsocks-2022",
			nc: panel.NodeConfig{
				Protocol:   "shadowsocks",
				ServerPort: 8388,
				Cipher:     "2022-blake3-aes-128-gcm",
				ServerKey:  "test-server-key",
			},
		},
		{
			name: "socks",
			nc: panel.NodeConfig{
				Protocol:   "socks",
				ServerPort: 1080,
			},
		},
		{
			name: "http",
			nc: panel.NodeConfig{
				Protocol:   "http",
				ServerPort: 8080,
			},
		},
	}

	for _, tc := range protocols {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := buildConfig(testKernelCfg, testNodeSpec(&tc.nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
			if err != nil {
				t.Fatalf("buildConfig() error = %v", err)
			}

			data, err := json.Marshal(cfg)
			if err != nil {
				t.Fatalf("marshal failed: %v", err)
			}

			var parsed map[string]interface{}
			if err := json.Unmarshal(data, &parsed); err != nil {
				t.Fatalf("invalid JSON: %v", err)
			}

			// Check required top-level fields
			for _, key := range []string{"log", "stats", "policy", "outbounds", "routing"} {
				if _, ok := parsed[key]; !ok {
					t.Errorf("missing top-level key: %s", key)
				}
			}

			if _, ok := parsed["inbounds"]; !ok {
				t.Error("missing inbounds")
			}

			t.Logf("config size: %d bytes", len(data))
		})
	}
}

func TestBuildConfig_VMess_Users(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 10086,
	}
	cfg, err := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	if err != nil {
		t.Fatalf("buildConfig() error = %v", err)
	}
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})

	if ib["protocol"] != "vmess" {
		t.Errorf("expected protocol vmess, got %v", ib["protocol"])
	}

	settings := ib["settings"].(map[string]interface{})
	clients := settings["clients"].([]interface{})

	if len(clients) != 2 {
		t.Fatalf("expected 2 clients, got %d", len(clients))
	}

	c1 := clients[0].(map[string]interface{})
	if c1["email"] != "user@1" {
		t.Errorf("expected email user@1, got %v", c1["email"])
	}
	if c1["id"] != "279d4f89-3a2c-488d-a67c-2d39a72acdde" {
		t.Errorf("unexpected UUID: %v", c1["id"])
	}
}

func TestBuildConfig_VLESS_Flow(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
		Flow:       "xtls-rprx-vision",
		TLS:        2,
		TLSSettings: map[string]interface{}{
			"private_key": "pk",
			"server_name": "example.com",
		},
	}
	cfg, err := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	if err != nil {
		t.Fatalf("buildConfig() error = %v", err)
	}
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})
	settings := ib["settings"].(map[string]interface{})
	clients := settings["clients"].([]interface{})
	c1 := clients[0].(map[string]interface{})

	if c1["flow"] != "xtls-rprx-vision" {
		t.Errorf("expected flow xtls-rprx-vision, got %v", c1["flow"])
	}

	ss := ib["streamSettings"].(map[string]interface{})
	if ss["security"] != "reality" {
		t.Errorf("expected security reality, got %v", ss["security"])
	}
}

// --- TCP + HTTP camouflage (header) ---
//
// The panel sends a TCP+HTTP node as network "tcp" plus
// network_settings.header in the V2Ray/Xray JSON shape:
// {"type": "http", "request": {"path": ["/"], "method": "GET",
// "headers": {...}, "version": "1.1"}, "response": {...}}.
// applyStreamSettings used to hit `case "tcp": // default, no extra
// settings` and drop the header entirely, so the inbound ran bare TCP
// while the client sent HTTP-wrapped data and the handshake failed
// (VMess "bad request").

// tcpHTTPHeaderSettings builds the panel's network_settings.header
// value for tests.
func tcpHTTPHeaderSettings(headers map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"type": "http",
		"request": map[string]interface{}{
			"path":    []interface{}{"/"},
			"method":  "GET",
			"headers": headers,
			"version": "1.1",
		},
		"response": map[string]interface{}{
			"reason":  "OK",
			"status":  "200",
			"version": "1.1",
		},
	}
}

// tcpHTTPStreamSettings builds a config for a TCP+HTTP node and returns
// its streamSettings map.
func tcpHTTPStreamSettings(t *testing.T, nc panel.NodeConfig) map[string]interface{} {
	t.Helper()
	cfg, err := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	if err != nil {
		t.Fatalf("buildConfig() error = %v", err)
	}
	data, _ := json.Marshal(cfg)
	var parsed map[string]interface{}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})
	ss, ok := ib["streamSettings"].(map[string]interface{})
	if !ok {
		t.Fatalf("streamSettings missing, got %v", ib["streamSettings"])
	}
	return ss
}

func TestBuildConfig_VMess_TCPHTTP_EmptyHeaders(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 8283,
		Network:    "tcp",
		NetworkSettings: map[string]interface{}{
			"header": tcpHTTPHeaderSettings(map[string]interface{}{}),
		},
	}
	ss := tcpHTTPStreamSettings(t, nc)
	if ss["network"] != "tcp" {
		t.Errorf("expected network tcp, got %v", ss["network"])
	}
	tcpSettings, ok := ss["tcpSettings"].(map[string]interface{})
	if !ok {
		t.Fatalf("TCP+HTTP node must have tcpSettings, got none (bare TCP)")
	}
	header, ok := tcpSettings["header"].(map[string]interface{})
	if !ok {
		t.Fatalf("tcpSettings must carry header, got %v", tcpSettings)
	}
	if header["type"] != "http" {
		t.Errorf("expected header type http, got %v", header["type"])
	}
	req, ok := header["request"].(map[string]interface{})
	if !ok {
		t.Fatalf("header request missing, got %v", header["request"])
	}
	if req["method"] != "GET" {
		t.Errorf("expected request method GET, got %v", req["method"])
	}
	path, ok := req["path"].([]interface{})
	if !ok || len(path) != 1 || path[0] != "/" {
		t.Errorf("expected request path [\"/\"], got %v", req["path"])
	}
	// Empty panel headers must not restrict Host: the request headers
	// carry no Host entry, so the server accepts any client Host
	// (free-flow usage). Xray's server check is path-only anyway.
	headers, ok := req["headers"].(map[string]interface{})
	if !ok {
		t.Fatalf("header request headers missing, got %v", req["headers"])
	}
	if _, ok := headers["Host"]; ok {
		t.Errorf("empty headers must not set a Host entry, got %v", headers["Host"])
	}
}

func TestBuildConfig_VLESS_TCPHTTP_WithHost(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 801,
		Network:    "tcp",
		NetworkSettings: map[string]interface{}{
			"header": tcpHTTPHeaderSettings(map[string]interface{}{
				"Host":       "example.com",
				"User-Agent": "Mozilla/5.0",
			}),
		},
	}
	ss := tcpHTTPStreamSettings(t, nc)
	tcpSettings, ok := ss["tcpSettings"].(map[string]interface{})
	if !ok {
		t.Fatalf("TCP+HTTP node must have tcpSettings, got none (bare TCP)")
	}
	header, ok := tcpSettings["header"].(map[string]interface{})
	if !ok {
		t.Fatalf("tcpSettings must carry header, got %v", tcpSettings)
	}
	req, ok := header["request"].(map[string]interface{})
	if !ok {
		t.Fatalf("header request missing, got %v", header["request"])
	}
	headers, ok := req["headers"].(map[string]interface{})
	if !ok {
		t.Fatalf("header request headers missing, got %v", req["headers"])
	}
	if headers["Host"] != "example.com" {
		t.Errorf("expected request header Host example.com, got %v", headers["Host"])
	}
	if headers["User-Agent"] != "Mozilla/5.0" {
		t.Errorf("expected request header User-Agent Mozilla/5.0, got %v", headers["User-Agent"])
	}
}

func TestBuildConfig_VMess_TCP_NoHeader(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 8283,
		Network:    "tcp",
	}
	ss := tcpHTTPStreamSettings(t, nc)
	if _, ok := ss["tcpSettings"]; ok {
		t.Errorf("plain TCP node without an http header must stay bare TCP, got tcpSettings %v", ss["tcpSettings"])
	}
}

func TestBuildConfig_VMess_TCPHTTP_HeaderTypeNone(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 8283,
		Network:    "tcp",
		NetworkSettings: map[string]interface{}{
			"header": map[string]interface{}{"type": "none"},
		},
	}
	ss := tcpHTTPStreamSettings(t, nc)
	if _, ok := ss["tcpSettings"]; ok {
		t.Errorf("TCP node with a non-http header must stay bare TCP, got tcpSettings %v", ss["tcpSettings"])
	}
}

// TestBuildConfig_VMess_TCPHTTP_LoadsInXray proves the generated
// TCP+HTTP config is accepted end-to-end by the pinned xray: the JSON
// config loader parses tcpSettings.header into the HTTP authenticator.
// A malformed header (wrong field names/types) fails here — not on a
// live node.
func TestBuildConfig_VMess_TCPHTTP_LoadsInXray(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 8283,
		Network:    "tcp",
		NetworkSettings: map[string]interface{}{
			"header": tcpHTTPHeaderSettings(map[string]interface{}{}),
		},
	}
	cfg, err := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	if err != nil {
		t.Fatalf("buildConfig() error = %v", err)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if _, err := serial.LoadJSONConfig(bytes.NewReader(data)); err != nil {
		t.Fatalf("xray LoadJSONConfig with TCP+HTTP header: %v", err)
	}
}

func TestBuildRouting_Default(t *testing.T) {
	routing := buildRouting(nil, nil, nil)
	rules := routing["rules"].([]M)

	if len(rules) != 1 {
		t.Fatalf("expected 1 default rule, got %d", len(rules))
	}

	if rules[0]["outboundTag"] != "block" {
		t.Errorf("expected block outbound, got %v", rules[0]["outboundTag"])
	}
	ips := rules[0]["ip"].([]string)
	if len(ips) < 5 {
		t.Errorf("expected multiple private CIDRs, got %d", len(ips))
	}
}

func TestBuildRouting_WithRules(t *testing.T) {
	rules := []panel.RouteRule{
		{
			ID:     1,
			Match:  []string{"*.baidu.com", "*.qq.com", "10.0.0.0/8"},
			Action: "block",
		},
		{
			ID:     2,
			Match:  []string{"*.google.com"},
			Action: "direct",
		},
	}

	routing := buildRouting(testRouteRules(rules), nil, nil)
	xrayRules := routing["rules"].([]M)

	// 1 default + 2 domain rules + 1 IP rule = 4
	if len(xrayRules) != 4 {
		t.Fatalf("expected 4 rules, got %d", len(xrayRules))
	}

	// Rule 1: domains block
	r1 := xrayRules[1]
	domains := r1["domain"].([]string)
	if len(domains) != 2 {
		t.Fatalf("expected 2 domains, got %d", len(domains))
	}
	if domains[0] != "domain:baidu.com" || domains[1] != "domain:qq.com" {
		t.Errorf("unexpected domains: %v", domains)
	}
	if r1["outboundTag"] != "block" {
		t.Errorf("expected block, got %v", r1["outboundTag"])
	}

	// Rule 2: IP block
	r2 := xrayRules[2]
	ips := r2["ip"].([]string)
	if len(ips) != 1 || ips[0] != "10.0.0.0/8" {
		t.Errorf("unexpected IPs: %v", ips)
	}

	// Rule 3: direct
	r3 := xrayRules[3]
	if r3["outboundTag"] != "direct" {
		t.Errorf("expected direct, got %v", r3["outboundTag"])
	}
}

func TestBuildRouting_WithCustomRouteRules(t *testing.T) {
	customRules := []model.CustomRouteRule{
		{
			Name: "proxy-web",
			Match: model.RouteMatch{
				Domains:        []string{"full.example.com"},
				DomainSuffixes: []string{"example.org"},
				Ports:          []string{"80", "443-445"},
				Networks:       []string{"tcp", "udp"},
				SourceCIDRs:    []string{"192.168.1.0/24"},
				SourcePorts:    []string{"1000-1002"},
			},
			Action: model.RouteAction{Type: "route", Target: "warp-jp"},
		},
	}

	routing := buildRouting(nil, customRules, nil)
	xrayRules := routing["rules"].([]M)
	if len(xrayRules) != 6 {
		t.Fatalf("expected 6 rules, got %d", len(xrayRules))
	}
	// Private-segment block is now first, ahead of structured rules.
	if xrayRules[0]["outboundTag"] != "block" {
		t.Fatalf("expected private block first, got %v", xrayRules[0]["outboundTag"])
	}
	if xrayRules[1]["outboundTag"] != "warp-jp" {
		t.Fatalf("expected first custom outbound warp-jp, got %v", xrayRules[1]["outboundTag"])
	}
	if got := xrayRules[1]["domain"].([]string); len(got) != 2 || got[0] != "full.example.com" || got[1] != "domain:example.org" {
		t.Fatalf("unexpected custom domains: %v", got)
	}
	if got := xrayRules[2]["port"]; got != "80,443-445" {
		t.Fatalf("unexpected port matcher: %v", got)
	}
	if got := xrayRules[3]["network"]; got != "tcp,udp" {
		t.Fatalf("unexpected network matcher: %v", got)
	}
	if got := xrayRules[4]["source"].([]string); len(got) != 1 || got[0] != "192.168.1.0/24" {
		t.Fatalf("unexpected source cidr matcher: %v", got)
	}
	if got := xrayRules[5]["sourcePort"]; got != "1000-1002" {
		t.Fatalf("unexpected source port matcher: %v", got)
	}
}

func TestBuildRouting_PrivateBlockPrecedesCustomRules(t *testing.T) {
	// Private block first (SSRF guard), then structured, then raw:
	// a structured rule covering a private CIDR is shadowed by the
	// block, and a raw rule can no longer bypass it either.
	raw := []map[string]any{{"type": "field", "domain": []string{"keyword:raw"}, "outboundTag": "raw-tag"}}
	custom := []model.CustomRouteRule{{
		Match:  model.RouteMatch{DomainSuffixes: []string{"structured.example"}},
		Action: model.RouteAction{Type: "direct"},
	}}
	routing := buildRouting(nil, custom, raw)
	xrayRules := routing["rules"].([]M)
	if len(xrayRules) != 3 {
		t.Fatalf("expected 3 rules, got %d", len(xrayRules))
	}
	if xrayRules[0]["outboundTag"] != "block" {
		t.Fatalf("expected private block first, got %v", xrayRules[0]["outboundTag"])
	}
	if xrayRules[1]["outboundTag"] != "direct" {
		t.Fatalf("expected structured rule second, got %v", xrayRules[1]["outboundTag"])
	}
	if xrayRules[2]["outboundTag"] != "raw-tag" {
		t.Fatalf("expected raw custom rule third, got %v", xrayRules[2]["outboundTag"])
	}

	// A structured rule for a private CIDR must also sit behind the block.
	private := []model.CustomRouteRule{{
		Match:  model.RouteMatch{IPCIDRs: []string{"10.0.0.0/8"}},
		Action: model.RouteAction{Type: "direct"},
	}}
	routing = buildRouting(nil, private, nil)
	xrayRules = routing["rules"].([]M)
	if len(xrayRules) != 2 || xrayRules[0]["outboundTag"] != "block" || xrayRules[1]["outboundTag"] != "direct" {
		t.Fatalf("private-covering structured rule must rank after the block, got %v", xrayRules)
	}
}

func TestBuildConfig_LogLevel(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"debug", "debug"},
		{"info", "info"},
		{"warn", "warning"},
		{"error", "error"},
		{"", "warning"},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			result := xrayLogLevel(tc.input)
			if result != tc.expected {
				t.Errorf("xrayLogLevel(%q) = %q, want %q", tc.input, result, tc.expected)
			}
		})
	}
}

func TestBuildConfig_StatsEnabled(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 10086,
	}
	cfg, err := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	if err != nil {
		t.Fatalf("buildConfig() error = %v", err)
	}
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	// Verify stats is enabled
	if _, ok := parsed["stats"]; !ok {
		t.Error("stats not enabled")
	}

	// Verify policy enables user stats
	policy := parsed["policy"].(map[string]interface{})
	levels := policy["levels"].(map[string]interface{})
	level0 := levels["0"].(map[string]interface{})

	if v, ok := level0["statsUserUplink"]; !ok || v != true {
		t.Error("statsUserUplink not enabled")
	}
	if v, ok := level0["statsUserDownlink"]; !ok || v != true {
		t.Error("statsUserDownlink not enabled")
	}
}

func TestBuildConfig_Shadowsocks_MultiUserTraditional(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
		Cipher:     "aes-128-gcm",
	}
	cfg, err := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	if err != nil {
		t.Fatalf("buildConfig() error = %v", err)
	}
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})
	settings := ib["settings"].(map[string]interface{})

	if settings["method"] != "aes-128-gcm" {
		t.Errorf("expected method aes-128-gcm, got %v", settings["method"])
	}
	clients := settings["clients"].([]interface{})
	if len(clients) != len(testUsers) {
		t.Fatalf("expected %d clients, got %d", len(testUsers), len(clients))
	}
	c0 := clients[0].(map[string]interface{})
	if c0["method"] != "aes-128-gcm" {
		t.Errorf("expected per-user method aes-128-gcm, got %v", c0["method"])
	}
	if c0["password"] != testUsers[0].UUID {
		t.Errorf("expected password %s, got %v", testUsers[0].UUID, c0["password"])
	}
}

func TestBuildConfig_Shadowsocks_MultiUser(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 8388,
		Cipher:     "2022-blake3-aes-128-gcm",
		ServerKey:  "server-key",
	}
	cfg, err := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	if err != nil {
		t.Fatalf("buildConfig() error = %v", err)
	}
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})
	settings := ib["settings"].(map[string]interface{})

	if settings["password"] != "server-key" {
		t.Errorf("expected server key, got %v", settings["password"])
	}
	clients := settings["clients"].([]interface{})
	if len(clients) != 2 {
		t.Fatalf("expected 2 clients, got %d", len(clients))
	}
}

func TestBuildConfig_SocksStats(t *testing.T) {
	nc := panel.NodeConfig{
		Protocol:   "socks",
		ServerPort: 1080,
	}
	cfg, err := buildConfig(testKernelCfg, testNodeSpec(&nc), testUsers, kernel.TLSCert{})
	if err != nil {
		t.Fatalf("buildConfig() error = %v", err)
	}
	data, _ := json.Marshal(cfg)

	var parsed map[string]interface{}
	json.Unmarshal(data, &parsed)

	inbounds := parsed["inbounds"].([]interface{})
	ib := inbounds[0].(map[string]interface{})
	settings := ib["settings"].(map[string]interface{})
	accounts := settings["accounts"].([]interface{})

	if len(accounts) == 0 {
		t.Fatal("no accounts in socks config")
	}

	a1 := accounts[0].(map[string]interface{})
	if a1["email"] != "user@1" {
		t.Errorf("expected email user@1 for socks account, got %v", a1["email"])
	}
}

func TestEchPEMToBase64(t *testing.T) {
	// Valid ECH KEYS PEM
	rawBytes := []byte{0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x03, 0xCA, 0xFE, 0x00}
	pemBlock := &pem.Block{Type: "ECH KEYS", Bytes: rawBytes}
	pemStr := string(pem.EncodeToMemory(pemBlock))

	result := echPEMToBase64([]byte(pemStr))
	expected := base64.StdEncoding.EncodeToString(rawBytes)
	if result != expected {
		t.Errorf("echPEMToBase64 got %q, want %q", result, expected)
	}

	// Wrong PEM type should return empty
	wrongBlock := &pem.Block{Type: "ECH CONFIGS", Bytes: rawBytes}
	wrongPEM := string(pem.EncodeToMemory(wrongBlock))
	if got := echPEMToBase64([]byte(wrongPEM)); got != "" {
		t.Errorf("echPEMToBase64 should reject ECH CONFIGS, got %q", got)
	}

	// Invalid PEM should return empty
	if got := echPEMToBase64([]byte("-----BEGIN GARBAGE-----\nwhat\n-----END GARBAGE-----")); got != "" {
		t.Errorf("echPEMToBase64 should reject invalid PEM, got %q", got)
	}

	// Raw base64 passthrough
	raw := "AAQDQKDIAAMD"
	if got := echPEMToBase64([]byte(raw)); got != raw {
		t.Errorf("echPEMToBase64 raw passthrough: got %q, want %q", got, raw)
	}
}

func TestExtractECHServerKeys(t *testing.T) {
	rawBytes := []byte{0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x03, 0xCA, 0xFE, 0x00}
	pemBlock := &pem.Block{Type: "ECH KEYS", Bytes: rawBytes}
	pemStr := string(pem.EncodeToMemory(pemBlock))

	tests := []struct {
		name   string
		tls    map[string]interface{}
		expect string
	}{
		{"no ech", map[string]interface{}{}, ""},
		{"disabled", map[string]interface{}{"ech": map[string]interface{}{"enabled": false, "key": pemStr}}, ""},
		{"enabled with key", map[string]interface{}{"ech": map[string]interface{}{"enabled": true, "key": pemStr}}, base64.StdEncoding.EncodeToString(rawBytes)},
		{"enabled no key", map[string]interface{}{"ech": map[string]interface{}{"enabled": true}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractECHServerKeys(tt.tls)
			if got != tt.expect {
				t.Errorf("got %q, want %q", got, tt.expect)
			}
		})
	}
}

// TestBuildConfigBlockAds covers the built-in ad-blocking rule (v1.0.5) on
// the xray kernel: with geosite.dat present the routing gains a
// geosite:category-ads-all block rule right after the private-IP block;
// without the data file the rule is skipped so a failed download can
// never take the node down (2026-11-27 incident).
func TestBuildConfigBlockAds(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
	}
	routingRules := func(cfg M) []M {
		routing, ok := cfg["routing"].(M)
		if !ok {
			t.Fatal("missing routing section")
		}
		rules, ok := routing["rules"].([]M)
		if !ok {
			t.Fatal("missing routing rules")
		}
		return rules
	}
	hasAdsRule := func(rules []M) bool {
		for _, r := range rules {
			if domains, ok := r["domain"].([]string); ok {
				for _, d := range domains {
					if d == "geosite:category-ads-all" {
						if v, ok := r["outboundTag"]; ok && v == "block" {
							return true
						}
					}
				}
			}
		}
		return false
	}

	// File present: ads rule at index 1, right after the private block.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), []byte("fake-dat"), 0o600); err != nil {
		t.Fatal(err)
	}
	kcfg := testKernelCfg
	kcfg.BlockAds = true
	kcfg.GeoDataDir = dir
	cfg, err := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	rules := routingRules(cfg)
	if len(rules) != 2 {
		t.Fatalf("rules: got %d, want 2 (private block + ads)", len(rules))
	}
	if !hasAdsRule(rules) {
		t.Fatalf("ads rule missing: %+v", rules)
	}

	// File missing: no ads rule, only the private block.
	emptyDir := t.TempDir()
	kcfg.GeoDataDir = emptyDir
	cfg, err = buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	rules = routingRules(cfg)
	if len(rules) != 1 {
		t.Fatalf("rules without data file: got %d, want 1 (private block only)", len(rules))
	}
	if hasAdsRule(rules) {
		t.Fatal("ads rule emitted without its data file")
	}

	// Flag off: nothing, even with the file present.
	kcfg.BlockAds = false
	kcfg.GeoDataDir = dir
	cfg, err = buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if hasAdsRule(routingRules(cfg)) {
		t.Fatal("ads rule emitted with BlockAds off")
	}
}

// TestBuildConfigBlockAdsLoadsInXray proves the BlockAds config is accepted
// by xray's own JSON loader — the same serial.LoadJSONConfig call Start()
// makes. The geosite:category-ads-all routing rule must survive xray's
// protobuf JSON mapping, and xray resolves the category while parsing,
// so the test builds a minimal but REAL geosite.dat (a fake file fails
// the load) and points xray at it via XRAY_LOCATION_ASSET, mirroring
// ensureGeoData in production.
func TestBuildConfigBlockAdsLoadsInXray(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
	}
	dir := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), testGeoSiteDat(t), 0o600); err != nil {
		t.Fatal(err)
	}
	kcfg := testKernelCfg
	kcfg.BlockAds = true
	kcfg.GeoDataDir = dir
	cfg, err := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if _, err := serial.LoadJSONConfig(bytes.NewReader(data)); err != nil {
		t.Fatalf("xray LoadJSONConfig with ads rule: %v", err)
	}
}

// TestBuildConfigBlockRules covers the v1.0.8 V2bX route-block rules on
// the xray kernel: every enabled rule is spliced after the private-IP
// block in the defined order; geosite rules are skipped when the data
// file is missing (never-brick, 2026-11-27 incident); the port and
// domain-literal rules need no data file. BlockBTProto additionally
// enables minimal sniffing on the inbound.
func TestBuildConfigBlockRules(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
	}
	allOn := func() config.KernelConfig {
		kcfg := testKernelCfg
		kcfg.BlockAds = true
		kcfg.BlockBTProto = true
		kcfg.BlockPTTracker = true
		kcfg.BlockSMTP = true
		kcfg.BlockAntivirus = true
		kcfg.BlockCompetitor = true
		kcfg.BlockAbuse = true
		return kcfg
	}
	routingRules := func(t *testing.T, cfg M) []M {
		t.Helper()
		routing, ok := cfg["routing"].(M)
		if !ok {
			t.Fatal("missing routing section")
		}
		rules, ok := routing["rules"].([]M)
		if !ok {
			t.Fatal("missing routing rules")
		}
		return rules
	}
	inbound := func(t *testing.T, cfg M) M {
		t.Helper()
		inbounds, ok := cfg["inbounds"].([]M)
		if !ok || len(inbounds) == 0 {
			t.Fatal("missing inbounds")
		}
		return inbounds[0]
	}
	domainsOf := func(r M) []string {
		d, _ := r["domain"].([]string)
		return d
	}
	// matcher identifies a rule by its distinguishing matcher value.
	ruleHas := func(rules []M, key string, val string) bool {
		for _, r := range rules {
			switch key {
			case "domain":
				for _, d := range domainsOf(r) {
					if d == val {
						return true
					}
				}
			case "protocol":
				if p, ok := r["protocol"].([]string); ok {
					for _, v := range p {
						if v == val {
							return true
						}
					}
				}
			case "port":
				if p, ok := r["port"]; ok && p == 25 {
					return true
				}
			}
		}
		return false
	}

	t.Run("all on with geosite.dat", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), []byte("fake-dat"), 0o600); err != nil {
			t.Fatal(err)
		}
		kcfg := allOn()
		kcfg.GeoDataDir = dir
		cfg, err := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
		if err != nil {
			t.Fatalf("buildConfig: %v", err)
		}
		rules := routingRules(t, cfg)
		// private block + 7 block rules
		if len(rules) != 8 {
			t.Fatalf("rules: got %d, want 8 (private block + 7 block rules)", len(rules))
		}
		// Private block still first.
		if rules[0]["outboundTag"] != "block" || rules[0]["ip"] == nil {
			t.Fatalf("rules[0] must be the private-IP block, got %+v", rules[0])
		}
		// Order: ads, bt-proto, pt-tracker, smtp, antivirus, competitor, abuse.
		want := []struct {
			key string
			val string
		}{
			{"domain", "geosite:category-ads-all"},
			{"protocol", "bittorrent"},
			{"domain", "geosite:category-public-tracker"},
			{"port", "25"},
			{"domain", "geosite:category-antivirus"},
			{"domain", "geosite:category-vpnservices"},
			{"domain", "domain:xunlei.com"},
		}
		for i, w := range want {
			if !ruleHas(rules[i+1:i+2], w.key, w.val) {
				t.Errorf("rules[%d]: want %s=%s, got %+v", i+1, w.key, w.val, rules[i+1])
			}
			if rules[i+1]["outboundTag"] != "block" {
				t.Errorf("rules[%d]: outboundTag want block, got %v", i+1, rules[i+1]["outboundTag"])
			}
		}
		// Full matcher shapes.
		if got := domainsOf(rules[3]); len(got) != 3 || got[0] != "geosite:category-public-tracker" || got[1] != "geosite:category-pt" || got[2] != "geosite:category-ipfs" {
			t.Errorf("pt-tracker domains: got %v", got)
		}
		if got := rules[4]["port"]; got != 25 {
			t.Errorf("smtp port: got %v (%T), want int 25", got, got)
		}
		if got := domainsOf(rules[7]); len(got) != 4 ||
			got[0] != "domain:xunlei.com" || got[1] != "domain:sandai.net" ||
			got[2] != `regexp:(.*\.|)(laomoe|jiyou|ssss|lolicp|vv1234|0z|4321q|868123|ksweb|mm126)\.(com|cloud|fun|cn|gs|xyz|cc)` ||
			got[3] != `regexp:(flows|miaoko)\.(pages)\.(dev)` {
			t.Errorf("abuse domains: got %v", got)
		}
		// BT sniffing: minimal {"enabled": true} on the inbound.
		sniff, ok := inbound(t, cfg)["sniffing"].(M)
		if !ok {
			t.Fatal("sniffing missing on inbound with BlockBTProto on")
		}
		if len(sniff) != 1 || sniff["enabled"] != true {
			t.Errorf("sniffing: got %v, want exactly {enabled: true}", sniff)
		}
	})

	t.Run("all off", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), []byte("fake-dat"), 0o600); err != nil {
			t.Fatal(err)
		}
		kcfg := testKernelCfg
		kcfg.GeoDataDir = dir
		cfg, err := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
		if err != nil {
			t.Fatalf("buildConfig: %v", err)
		}
		rules := routingRules(t, cfg)
		if len(rules) != 1 {
			t.Fatalf("rules with all toggles off: got %d, want 1 (private block only)", len(rules))
		}
		if _, ok := inbound(t, cfg)["sniffing"]; ok {
			t.Error("sniffing present with BlockBTProto off")
		}
	})

	t.Run("all on without geosite.dat", func(t *testing.T) {
		// Never-brick: geosite rules drop out, but bt-proto, smtp and
		// abuse (no data file needed) are still emitted.
		kcfg := allOn()
		kcfg.GeoDataDir = t.TempDir()
		cfg, err := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
		if err != nil {
			t.Fatalf("buildConfig: %v", err)
		}
		rules := routingRules(t, cfg)
		if len(rules) != 4 {
			t.Fatalf("rules without data file: got %d, want 4 (private + bt + smtp + abuse)", len(rules))
		}
		for _, w := range []struct{ key, val string }{
			{"domain", "geosite:category-ads-all"},
			{"domain", "geosite:category-public-tracker"},
			{"domain", "geosite:category-antivirus"},
			{"domain", "geosite:category-vpnservices"},
		} {
			if ruleHas(rules, w.key, w.val) {
				t.Errorf("geosite rule %s emitted without its data file", w.val)
			}
		}
		if !ruleHas(rules, "protocol", "bittorrent") {
			t.Error("bt-proto rule missing without data file")
		}
		if !ruleHas(rules, "port", "25") {
			t.Error("smtp rule missing without data file")
		}
		if !ruleHas(rules, "domain", "domain:xunlei.com") {
			t.Error("abuse rule missing without data file")
		}
	})

	t.Run("each rule individually", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), []byte("fake-dat"), 0o600); err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			name  string
			set   func(*config.KernelConfig)
			key   string
			val   string
			sniff bool
		}{
			{"ads", func(c *config.KernelConfig) { c.BlockAds = true }, "domain", "geosite:category-ads-all", false},
			{"bt-proto", func(c *config.KernelConfig) { c.BlockBTProto = true }, "protocol", "bittorrent", true},
			{"pt-tracker", func(c *config.KernelConfig) { c.BlockPTTracker = true }, "domain", "geosite:category-pt", false},
			{"smtp", func(c *config.KernelConfig) { c.BlockSMTP = true }, "port", "25", false},
			{"antivirus", func(c *config.KernelConfig) { c.BlockAntivirus = true }, "domain", "geosite:category-antivirus", false},
			{"competitor", func(c *config.KernelConfig) { c.BlockCompetitor = true }, "domain", "geosite:category-vpnservices", false},
			{"abuse", func(c *config.KernelConfig) { c.BlockAbuse = true }, "domain", "domain:sandai.net", false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				kcfg := testKernelCfg
				kcfg.GeoDataDir = dir
				tc.set(&kcfg)
				cfg, err := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
				if err != nil {
					t.Fatalf("buildConfig: %v", err)
				}
				rules := routingRules(t, cfg)
				if len(rules) != 2 {
					t.Fatalf("rules: got %d, want 2 (private block + %s)", len(rules), tc.name)
				}
				if !ruleHas(rules, tc.key, tc.val) {
					t.Fatalf("%s rule missing: %+v", tc.name, rules)
				}
				_, hasSniff := inbound(t, cfg)["sniffing"]
				if hasSniff != tc.sniff {
					t.Errorf("sniffing present=%v, want %v", hasSniff, tc.sniff)
				}
			})
		}
	})
}

// TestBuildConfigBlockRulesLoadsInXray proves the full v1.0.8 block-rule
// set is accepted by xray's own JSON loader — the same
// serial.LoadJSONConfig call Start() makes. The fixture is a REAL
// minimal geosite.dat with every category used (xray resolves geosite
// categories while parsing, so a fake file fails the load), and the
// abuse regexp: entries must parse too.
func TestBuildConfigBlockRulesLoadsInXray(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
	}
	dir := t.TempDir()
	t.Setenv("XRAY_LOCATION_ASSET", dir)
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), testGeoSiteDat(t), 0o600); err != nil {
		t.Fatal(err)
	}
	kcfg := testKernelCfg
	kcfg.BlockAds = true
	kcfg.BlockBTProto = true
	kcfg.BlockPTTracker = true
	kcfg.BlockSMTP = true
	kcfg.BlockAntivirus = true
	kcfg.BlockCompetitor = true
	kcfg.BlockAbuse = true
	kcfg.GeoDataDir = dir
	cfg, err := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if _, err := serial.LoadJSONConfig(bytes.NewReader(data)); err != nil {
		t.Fatalf("xray LoadJSONConfig with all block rules: %v", err)
	}
}

// testGeoSiteDat builds a minimal valid geosite.dat containing every
// category the built-in block rules reference, so tests can load configs
// referencing them without shipping the 11 MB real file.
func testGeoSiteDat(t *testing.T) []byte {
	t.Helper()
	entries := []struct {
		code   string
		domain string
	}{
		{"CATEGORY-ADS-ALL", "doubleclick.net"},
		{"CATEGORY-PUBLIC-TRACKER", "tracker.example.com"},
		{"CATEGORY-PT", "pt.example.com"},
		{"CATEGORY-IPFS", "ipfs.example.com"},
		{"CATEGORY-ANTIVIRUS", "av.example.com"},
		{"CATEGORY-VPNSERVICES", "vpn.example.com"},
	}
	list := &router.GeoSiteList{}
	for _, e := range entries {
		list.Entry = append(list.Entry, &router.GeoSite{
			CountryCode: e.code,
			Domain: []*router.Domain{{
				Type:  router.Domain_Domain,
				Value: e.domain,
			}},
		})
	}
	data, err := proto.Marshal(list)
	if err != nil {
		t.Fatalf("marshal geosite.dat: %v", err)
	}
	return data
}
