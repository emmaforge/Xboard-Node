package singbox

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

var testUsersPanel = []panel.User{
	{ID: 1, UUID: "aaaaaaaa-1111-2222-3333-444444444444", SpeedLimit: 0, DeviceLimit: 0},
	{ID: 2, UUID: "bbbbbbbb-5555-6666-7777-888888888888", SpeedLimit: 3, DeviceLimit: 2},
}

// --- Shadowsocks ---

var testUsers = model.UserSpecsFromPanel(testUsersPanel)

func testNodeSpec(nc *panel.NodeConfig) *model.NodeSpec { return model.NodeSpecFromPanel(nc) }

func testRouteRules(r []panel.RouteRule) []model.RouteRule {
	if r == nil {
		return nil
	}
	return model.NodeSpecFromPanel(&panel.NodeConfig{Routes: r}).Routes
}

func TestBuildInbound_Shadowsocks(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "type", "shadowsocks")
	assertMapValue(t, inbound, "method", "aes-128-gcm")
	assertMapValue(t, inbound, "listen_port", 111)

	users := inbound["users"].([]M)
	if len(users) != 2 {
		t.Fatalf("users: got %d, want 2", len(users))
	}
	assertMapValue(t, users[0], "name", "aaaaaaaa-1111-2222-3333-444444444444")
	assertMapValue(t, users[0], "password", "aaaaaaaa-1111-2222-3333-444444444444")
}

func TestBuildInbound_Shadowsocks2022(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 222,
		Cipher:     "2022-blake3-aes-128-gcm",
		ServerKey:  "base64serverkey==",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "method", "2022-blake3-aes-128-gcm")
	assertMapValue(t, inbound, "password", "base64serverkey==")
}

// --- VMess ---

func TestBuildInbound_VMess(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 443,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "type", "vmess")
	assertMapValue(t, inbound, "tag", "vmess-in")

	users := inbound["users"].([]M)
	assertMapValue(t, users[0], "uuid", "aaaaaaaa-1111-2222-3333-444444444444")
	assertMapValue(t, users[0], "alterId", 0)
}

func TestBuildInbound_VMess_WithTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 443,
		TLS:        1,
		ServerName: "example.com",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	tls := inbound["tls"].(M)
	assertMapValue(t, tls, "enabled", true)
	assertMapValue(t, tls, "server_name", "example.com")
	assertMapValue(t, tls, "certificate", []string{"CERT"})
	assertMapValue(t, tls, "key", []string{"KEY"})
}

// Panel tls=1 with cert_mode none (no paths): inbound must be plain — TLS terminated at nginx/CDN.
func TestBuildInbound_VMess_TLS_PanelOn_NoCertFiles(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 8888,
		Network:    "ws",
		TLS:        1,
		ServerName: "example.com",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if _, exists := inbound["tls"]; exists {
		t.Fatal("expected no tls block when cert/key paths are empty (nginx offload)")
	}
}

func TestBuildInbound_VMess_NoTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 80,
		TLS:        0,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if _, exists := inbound["tls"]; exists {
		t.Error("should not have TLS when tls=0")
	}
}

func TestBuildInbound_VMess_WithWebSocket(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 80,
		Network:    "ws",
		NetworkSettings: map[string]interface{}{
			"path": "/ws",
			"headers": map[string]interface{}{
				"Host": "example.com",
			},
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := inbound["transport"].(M)
	assertMapValue(t, transport, "type", "ws")
	assertMapValue(t, transport, "path", "/ws")
}

func TestBuildInbound_VMess_WithGRPC(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 443,
		Network:    "grpc",
		NetworkSettings: map[string]interface{}{
			"serviceName": "mygrpc",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := inbound["transport"].(M)
	assertMapValue(t, transport, "type", "grpc")
	assertMapValue(t, transport, "service_name", "mygrpc")
}

func TestBuildInbound_VMess_WithGRPCSnakeCaseServiceName(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 443,
		Network:    "grpc",
		NetworkSettings: map[string]interface{}{
			"service_name": "mygrpc-snake",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := inbound["transport"].(M)
	assertMapValue(t, transport, "type", "grpc")
	assertMapValue(t, transport, "service_name", "mygrpc-snake")
}

func TestBuildInbound_VMess_WithH2(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 443,
		Network:    "h2",
		NetworkSettings: map[string]interface{}{
			"path": "/h2path",
			"host": "example.com",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := inbound["transport"].(M)
	assertMapValue(t, transport, "type", "http")
	assertMapValue(t, transport, "path", "/h2path")
}

func TestBuildInbound_VMess_WithHTTPUpgrade(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 443,
		Network:    "httpupgrade",
		NetworkSettings: map[string]interface{}{
			"path": "/upgrade",
			"host": "example.com",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport := inbound["transport"].(M)
	assertMapValue(t, transport, "type", "httpupgrade")
	assertMapValue(t, transport, "path", "/upgrade")
	assertMapValue(t, transport, "host", "example.com")
}

// --- TCP + HTTP camouflage (header) ---
//
// The panel sends a TCP+HTTP node as network "tcp" plus
// network_settings.header in the V2Ray/Xray JSON shape:
// {"type": "http", "request": {"path": ["/"], "method": "GET",
// "headers": {...}, "version": "1.1"}, "response": {...}}.
// applyTransport used to return early for network "tcp" and drop the
// header entirely, so the inbound ran bare TCP while the client sent
// HTTP-wrapped data and the handshake failed (VMess "bad request").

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

func TestBuildInbound_VMess_TCPHTTP_EmptyHeaders(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 8283,
		Network:    "tcp",
		NetworkSettings: map[string]interface{}{
			"header": tcpHTTPHeaderSettings(map[string]interface{}{}),
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport, ok := inbound["transport"].(M)
	if !ok {
		t.Fatalf("TCP+HTTP node must have a transport, got none (bare TCP)")
	}
	assertMapValue(t, transport, "type", "http")
	assertMapValue(t, transport, "path", "/")
	assertMapValue(t, transport, "method", "GET")
	// Empty panel headers must NOT restrict Host: no host key, so the
	// server accepts any client Host (free-flow usage).
	if _, ok := transport["host"]; ok {
		t.Errorf("empty headers must not set transport host, got %v", transport["host"])
	}
	if _, ok := transport["headers"]; ok {
		t.Errorf("empty headers must not set transport headers, got %v", transport["headers"])
	}
}

func TestBuildInbound_VLESS_TCPHTTP_WithHost(t *testing.T) {
	nc := &panel.NodeConfig{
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
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	transport, ok := inbound["transport"].(M)
	if !ok {
		t.Fatalf("TCP+HTTP node must have a transport, got none (bare TCP)")
	}
	assertMapValue(t, transport, "type", "http")
	assertMapValue(t, transport, "path", "/")
	assertMapValue(t, transport, "method", "GET")
	assertMapValue(t, transport, "host", "example.com")
	// The Host header is promoted to the transport host field; the
	// remaining headers stay as response headers.
	headers, ok := transport["headers"].(M)
	if !ok {
		t.Fatalf("transport headers missing, got %v", transport["headers"])
	}
	assertMapValue(t, headers, "User-Agent", "Mozilla/5.0")
	if _, ok := headers["Host"]; ok {
		t.Errorf("Host must be promoted to transport host, not left in headers")
	}
}

func TestBuildInbound_VMess_TCP_NoHeader(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 8283,
		Network:    "tcp",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if _, ok := inbound["transport"]; ok {
		t.Errorf("plain TCP node without an http header must stay bare TCP, got transport %v", inbound["transport"])
	}
}

func TestBuildInbound_VMess_TCPHTTP_HeaderTypeNone(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 8283,
		Network:    "tcp",
		NetworkSettings: map[string]interface{}{
			"header": map[string]interface{}{"type": "none"},
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if _, ok := inbound["transport"]; ok {
		t.Errorf("TCP node with a non-http header must stay bare TCP, got transport %v", inbound["transport"])
	}
}

// TestBuildConfig_VMess_TCPHTTP_LoadsInSingBox proves the generated
// TCP+HTTP config is accepted end-to-end by the pinned sing-box: the
// option parse Start() makes, then box.New, which constructs the
// v2rayhttp server. A malformed transport (wrong field names/types)
// fails here — not on a live node.
func TestBuildConfig_VMess_TCPHTTP_LoadsInSingBox(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vmess",
		ServerPort: 8283,
		Network:    "tcp",
		NetworkSettings: map[string]interface{}{
			"header": tcpHTTPHeaderSettings(map[string]interface{}{}),
		},
	}
	kcfg := config.KernelConfig{LogLevel: "info"}
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = include.Context(ctx)
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		t.Fatalf("parse sing-box options: %v", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("box.New with TCP+HTTP transport: %v", err)
	}
	_ = instance.Close()
}

// --- VLESS ---

func TestBuildInbound_VLESS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "type", "vless")

	users := inbound["users"].([]M)
	assertMapValue(t, users[0], "uuid", "aaaaaaaa-1111-2222-3333-444444444444")
}

func TestBuildInbound_VLESS_WithFlow(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
		Flow:       "xtls-rprx-vision",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	users := inbound["users"].([]M)
	assertMapValue(t, users[0], "flow", "xtls-rprx-vision")
}

func TestBuildInbound_VLESS_Reality(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
		TLS:        2,
		TLSSettings: map[string]interface{}{
			"private_key": "test-private-key",
			"short_id":    "abc123",
			"dest":        "www.example.com:443",
			"server_name": "www.example.com",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	tls := inbound["tls"].(M)
	assertMapValue(t, tls, "enabled", true)

	reality := tls["reality"].(M)
	assertMapValue(t, reality, "enabled", true)
	assertMapValue(t, reality, "private_key", "test-private-key")

	handshake := reality["handshake"].(M)
	assertMapValue(t, handshake, "server", "www.example.com")
	assertMapValue(t, handshake, "server_port", 443)
}

func TestBuildInbound_VLESS_Reality_ShortIDArray(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "vless",
		ServerPort: 443,
		TLS:        2,
		TLSSettings: map[string]interface{}{
			"private_key": "pk",
			"short_id":    []interface{}{"id1", "id2"},
			"dest":        "example.com",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	reality := inbound["tls"].(M)["reality"].(M)
	ids := reality["short_id"].([]string)
	if len(ids) != 2 {
		t.Errorf("short_id: got %d entries, want 2", len(ids))
	}
}

// --- Trojan ---

func TestBuildInbound_Trojan_Reality(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 443,
		TLS:        2,
		TLSSettings: map[string]interface{}{
			"private_key": "test-private-key",
			"dest":        "gateway.example.com:8443",
			"server_name": "cdn.example.com",
		},
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	tls := inbound["tls"].(M)
	assertMapValue(t, tls, "enabled", true)
	assertMapValue(t, tls, "server_name", "cdn.example.com")

	reality := tls["reality"].(M)
	assertMapValue(t, reality, "enabled", true)
	assertMapValue(t, reality, "private_key", "test-private-key")

	handshake := reality["handshake"].(M)
	assertMapValue(t, handshake, "server", "gateway.example.com")
	assertMapValue(t, handshake, "server_port", 8443)
}

func TestBuildInbound_Trojan_NoTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 80,
		TLS:        0,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	// Without certificate paths there is no TLS layer; sing-box trojan needs certs or Reality.
	if _, exists := inbound["tls"]; exists {
		t.Fatal("expected no tls when cert paths are empty and tls=0")
	}
}

func TestBuildInbound_Trojan_WithTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "trojan",
		ServerPort: 443,
		TLS:        1,
		ServerName: "example.com",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	tls := inbound["tls"].(M)
	assertMapValue(t, tls, "enabled", true)
}

// --- Hysteria ---

func TestBuildInbound_Hysteria2(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "hysteria",
		ServerPort: 444,
		Version:    2,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, inbound, "type", "hysteria2")

	users := inbound["users"].([]M)
	assertMapValue(t, users[0], "password", "aaaaaaaa-1111-2222-3333-444444444444")

	tls := inbound["tls"].(M)
	assertMapValue(t, tls, "enabled", true)
}

func TestBuildInbound_Hysteria2_WithObfs(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:     "hysteria",
		ServerPort:   444,
		Version:      2,
		Obfs:         "salamander",
		ObfsPassword: "secret",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	obfs := inbound["obfs"].(M)
	assertMapValue(t, obfs, "type", "salamander")
	assertMapValue(t, obfs, "password", "secret")
}

func TestBuildInbound_Hysteria1(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "hysteria",
		ServerPort: 444,
		Version:    0,
		UpMbps:     100,
		DownMbps:   200,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, inbound, "type", "hysteria")
	assertMapValue(t, inbound, "up_mbps", 100)
	assertMapValue(t, inbound, "down_mbps", 200)

	users := inbound["users"].([]M)
	assertMapValue(t, users[0], "auth_str", "aaaaaaaa-1111-2222-3333-444444444444")
}

// --- TUIC ---

func TestBuildInbound_TUIC(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:          "tuic",
		ServerPort:        555,
		CongestionControl: "bbr",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, inbound, "type", "tuic")
	assertMapValue(t, inbound, "congestion_control", "bbr")

	users := inbound["users"].([]M)
	assertMapValue(t, users[0], "uuid", "aaaaaaaa-1111-2222-3333-444444444444")
	assertMapValue(t, users[0], "password", "aaaaaaaa-1111-2222-3333-444444444444")
}

// --- AnyTLS ---

func TestBuildInbound_AnyTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:      "anytls",
		ServerPort:    443,
		PaddingScheme: "stop=8\n0=30-30",
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, inbound, "type", "anytls")
	assertMapValue(t, inbound, "padding_scheme", "stop=8\n0=30-30")

	users := inbound["users"].([]M)
	assertMapValue(t, users[0], "password", "aaaaaaaa-1111-2222-3333-444444444444")
}

func TestBuildInbound_AnyTLS_NoPaddingScheme(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "anytls",
		ServerPort: 443,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	if _, exists := inbound["padding_scheme"]; exists {
		t.Error("should not have padding_scheme when empty")
	}
}

// --- Naive ---

func TestBuildInbound_Naive(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "naive",
		ServerPort: 443,
		TLS:        1,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, inbound, "type", "naive")

	users := inbound["users"].([]M)
	assertMapValue(t, users[0], "username", "1")
	assertMapValue(t, users[0], "password", "aaaaaaaa-1111-2222-3333-444444444444")

	tls := inbound["tls"].(M)
	assertMapValue(t, tls, "enabled", true)
}

// --- Socks ---

func TestBuildInbound_Socks(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "socks",
		ServerPort: 1080,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "type", "socks")

	users := inbound["users"].([]M)
	assertMapValue(t, users[0], "username", "aaaaaaaa-1111-2222-3333-444444444444")
	assertMapValue(t, users[0], "password", "aaaaaaaa-1111-2222-3333-444444444444")

	if _, exists := inbound["tls"]; exists {
		t.Error("socks should not have TLS")
	}
}

// --- HTTP ---

func TestBuildInbound_HTTP(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "http",
		ServerPort: 8080,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	assertMapValue(t, inbound, "type", "http")

	users := inbound["users"].([]M)
	assertMapValue(t, users[0], "username", "aaaaaaaa-1111-2222-3333-444444444444")
}

func TestBuildInbound_HTTP_WithTLS(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "http",
		ServerPort: 443,
		TLS:        1,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	tls := inbound["tls"].(M)
	assertMapValue(t, tls, "enabled", true)
}

// --- Unknown protocol ---

func TestBuildInbound_Unknown(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "unknown-proto",
		ServerPort: 999,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if inbound != nil {
		t.Errorf("unknown protocol should return nil, got %v", inbound)
	}
}

// --- buildConfig ---

func TestBuildConfig(t *testing.T) {
	kcfg := config.KernelConfig{LogLevel: "info"}
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
	}
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})

	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if len(data) == 0 {
		t.Error("empty JSON output")
	}

	logCfg := cfg["log"].(M)
	assertMapValue(t, logCfg, "level", "info")
	assertMapValue(t, logCfg, "timestamp", true)

	outbounds := cfg["outbounds"].([]M)
	if len(outbounds) != 2 {
		t.Errorf("outbounds: got %d, want 2", len(outbounds))
	}
	assertMapValue(t, outbounds[0], "type", "direct")
	assertMapValue(t, outbounds[1], "type", "block")

	inbounds := cfg["inbounds"].([]M)
	if len(inbounds) != 1 {
		t.Fatalf("inbounds: got %d, want 1", len(inbounds))
	}
	assertMapValue(t, inbounds[0], "type", "shadowsocks")
}

func TestBuildConfig_OutboundPriority(t *testing.T) {
	kcfg := config.KernelConfig{
		LogLevel: "info",
		CustomOutbound: []map[string]any{
			{"tag": "block", "type": "dns"}, // Local static override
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

	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	outbounds := cfg["outbounds"].([]M)

	// We have 2 overrides in input, so we should have exactly 2 outbounds total
	// (no auto-generated defaults for these tags)
	if len(outbounds) != 2 {
		t.Errorf("outbounds: got %d, want 2", len(outbounds))
	}

	foundDirect := false
	foundBlock := false

	for _, o := range outbounds {
		tag := o["tag"].(string)
		if tag == "direct" {
			foundDirect = true
			if o["type"] != "socks" {
				t.Errorf("expected 'direct' outbound to be type 'socks' (panel priority), got %v", o["type"])
			}
		}
		if tag == "block" {
			foundBlock = true
			if o["type"] != "dns" {
				t.Errorf("expected 'block' outbound to be type 'dns' (static config priority), got %v", o["type"])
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
		nc   *panel.NodeConfig
	}{
		{"shadowsocks", &panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 111, Cipher: "aes-128-gcm"}},
		{"vmess", &panel.NodeConfig{Protocol: "vmess", ServerPort: 443}},
		{"vless", &panel.NodeConfig{Protocol: "vless", ServerPort: 443}},
		{"trojan", &panel.NodeConfig{Protocol: "trojan", ServerPort: 443}},
		{"hysteria2", &panel.NodeConfig{Protocol: "hysteria", ServerPort: 444, Version: 2}},
		{"hysteria1", &panel.NodeConfig{Protocol: "hysteria", ServerPort: 444, Version: 1}},
		{"tuic", &panel.NodeConfig{Protocol: "tuic", ServerPort: 555}},
		{"anytls", &panel.NodeConfig{Protocol: "anytls", ServerPort: 443}},
		{"naive", &panel.NodeConfig{Protocol: "naive", ServerPort: 443}},
		{"socks", &panel.NodeConfig{Protocol: "socks", ServerPort: 1080}},
		{"http", &panel.NodeConfig{Protocol: "http", ServerPort: 8080}},
	}

	for _, tc := range protocols {
		t.Run(tc.name, func(t *testing.T) {
			cfg := buildConfig(config.KernelConfig{LogLevel: "warn"}, testNodeSpec(tc.nc), testUsers, kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
			data, err := json.Marshal(cfg)
			if err != nil {
				t.Fatalf("marshal %s: %v", tc.name, err)
			}
			var parsed map[string]interface{}
			if err := json.Unmarshal(data, &parsed); err != nil {
				t.Fatalf("round-trip %s: %v", tc.name, err)
			}
		})
	}
}

// --- Routes ---

func TestBuildRoutes_Default(t *testing.T) {
	route := buildRoutes(nil, nil, nil)
	assertMapValue(t, route, "final", "direct")

	rules := route["rules"].([]M)
	if len(rules) < 2 {
		t.Fatalf("expected at least 2 default rules, got %d", len(rules))
	}
	assertMapValue(t, rules[0], "outbound", "block")
	assertMapValue(t, rules[1], "outbound", "block")
}

func TestBuildRoutes_WithCustomRules(t *testing.T) {
	rules := []panel.RouteRule{
		{ID: 1, Match: []string{"blocked.com"}, Action: "block"},
		{ID: 2, Match: []string{"10.0.0.0/8"}, Action: "block"},
		{ID: 3, Match: []string{"allowed.com"}, Action: "direct"},
	}
	route := buildRoutes(testRouteRules(rules), nil, nil)
	allRules := route["rules"].([]M)

	if len(allRules) != 5 {
		t.Fatalf("rules count: got %d, want 5", len(allRules))
	}

	assertMapValue(t, allRules[2], "outbound", "block")
	if _, ok := allRules[2]["domain_suffix"]; !ok {
		t.Error("domain rule should use domain_suffix")
	}

	assertMapValue(t, allRules[3], "outbound", "block")
	if _, ok := allRules[3]["ip_cidr"]; !ok {
		t.Error("IP rule should use ip_cidr")
	}
}

func TestBuildRoutes_MultiMatch(t *testing.T) {
	// A single route with mixed domain + CIDR matches should produce separate rules
	// Wildcard *.evil.com should become evil.com for domain_suffix
	rules := []panel.RouteRule{
		{ID: 1, Match: []string{"*.evil.com", "bad.org", "192.168.1.0/24"}, Action: "block"},
		{ID: 2, Match: []string{"*.bypass.com"}, Action: "direct"},
	}
	route := buildRoutes(testRouteRules(rules), nil, nil)
	allRules := route["rules"].([]M)

	// 2 default private-IP rules + 1 domain rule + 1 CIDR rule + 1 domain rule = 5
	if len(allRules) != 5 {
		t.Fatalf("rules count: got %d, want 5", len(allRules))
	}

	// Rule #2 (index 2): domains from first route (wildcards stripped)
	domains := allRules[2]["domain_suffix"].([]string)
	if len(domains) != 2 || domains[0] != "evil.com" || domains[1] != "bad.org" {
		t.Errorf("domain_suffix: got %v, want [evil.com bad.org]", domains)
	}
	assertMapValue(t, allRules[2], "outbound", "block")

	// Rule #3 (index 3): CIDRs from first route
	cidrs := allRules[3]["ip_cidr"].([]string)
	if len(cidrs) != 1 || cidrs[0] != "192.168.1.0/24" {
		t.Errorf("ip_cidr: got %v, want [192.168.1.0/24]", cidrs)
	}
	assertMapValue(t, allRules[3], "outbound", "block")

	// Rule #4 (index 4): direct rule (wildcard stripped)
	directDomains := allRules[4]["domain_suffix"].([]string)
	if len(directDomains) != 1 || directDomains[0] != "bypass.com" {
		t.Errorf("direct domain_suffix: got %v, want [bypass.com]", directDomains)
	}
	assertMapValue(t, allRules[4], "outbound", "direct")
}

func TestBuildRoutes_WithCustomRouteRules(t *testing.T) {
	customRules := []model.CustomRouteRule{
		{
			Name: "direct-mixed",
			Match: model.RouteMatch{
				Domains:        []string{"full.example.com"},
				DomainSuffixes: []string{"example.org"},
				IPCIDRs:        []string{"1.1.1.0/24"},
				Ports:          []string{"53", "1000-1002"},
				Networks:       []string{"tcp"},
				SourceCIDRs:    []string{"10.10.0.0/16"},
				SourcePorts:    []string{"2000-2001"},
			},
			Action: model.RouteAction{Type: "direct"},
		},
	}
	route := buildRoutes(nil, customRules, nil)
	allRules := route["rules"].([]M)
	if len(allRules) != 9 {
		t.Fatalf("rules count: got %d, want 9", len(allRules))
	}
	if allRules[0]["domain"].([]string)[0] != "full.example.com" {
		t.Fatalf("unexpected exact domain rule: %v", allRules[0])
	}
	if allRules[1]["domain_suffix"].([]string)[0] != "example.org" {
		t.Fatalf("unexpected domain suffix rule: %v", allRules[1])
	}
	if allRules[2]["ip_cidr"].([]string)[0] != "1.1.1.0/24" {
		t.Fatalf("unexpected ip cidr rule: %v", allRules[2])
	}
	if allRules[3]["port"].([]int)[0] != 53 {
		t.Fatalf("unexpected port rule: %v", allRules[3])
	}
	if allRules[4]["network"].([]string)[0] != "tcp" {
		t.Fatalf("unexpected network rule: %v", allRules[4])
	}
	if allRules[5]["source_ip_cidr"].([]string)[0] != "10.10.0.0/16" {
		t.Fatalf("unexpected source cidr rule: %v", allRules[5])
	}
	if allRules[6]["source_port_range"].([]string)[0] != "2000:2001" {
		t.Fatalf("unexpected source port rule: %v", allRules[6])
	}
}

func TestBuildRoutes_StructuredCustomRulesRemainFirst(t *testing.T) {
	raw := []map[string]any{{"domain": []string{"raw.example.com"}, "outbound": "raw-tag"}}
	custom := []model.CustomRouteRule{{
		Match:  model.RouteMatch{DomainSuffixes: []string{"structured.example"}},
		Action: model.RouteAction{Type: "direct"},
	}}
	route := buildRoutes(nil, custom, raw)
	allRules := route["rules"].([]M)
	if allRules[0]["outbound"] != "direct" {
		t.Fatalf("expected structured route first, got %v", allRules[0]["outbound"])
	}
	// B16: raw custom rules must rank AFTER the private-IP blocks, so
	// a raw rule can no longer bypass the SSRF block. Order is now:
	// structured (0), private blocks (1,2), raw (3).
	if allRules[1]["outbound"] != "block" || allRules[2]["outbound"] != "block" {
		t.Fatalf("expected private-IP blocks at 1,2, got %v / %v", allRules[1]["outbound"], allRules[2]["outbound"])
	}
	if allRules[3]["outbound"] != "raw-tag" {
		t.Fatalf("expected raw custom route after private blocks, got %v", allRules[3]["outbound"])
	}
}

func TestInsertAfterPrivateBlocks(t *testing.T) {
	existing := []M{
		{"domain_suffix": []string{"panel.example"}, "outbound": "direct"},
		{"ip_cidr": []string{"10.0.0.0/8", "192.168.0.0/16"}, "outbound": "block"},
		{"ip_cidr": []string{"fc00::/7"}, "outbound": "block"},
		{"domain_suffix": []string{"after.example"}, "outbound": "direct"},
	}
	got := insertAfterPrivateBlocks(existing, []any{
		map[string]any{"domain": []string{"custom.example"}, "outbound": "custom-tag"},
	})
	if len(got) != 5 {
		t.Fatalf("rules count: got %d, want 5", len(got))
	}
	if got[3]["outbound"] != "custom-tag" {
		t.Fatalf("custom rule should sit right after the private blocks, got order %v", []any{got[0]["outbound"], got[1]["outbound"], got[2]["outbound"], got[3]["outbound"], got[4]["outbound"]})
	}
	// No private blocks present: falls back to prepend.
	plain := []M{{"domain_suffix": []string{"a.example"}, "outbound": "direct"}}
	got = insertAfterPrivateBlocks(plain, []any{
		map[string]any{"domain": []string{"c.example"}, "outbound": "custom-tag"},
	})
	if got[0]["outbound"] != "custom-tag" {
		t.Fatalf("without private blocks custom rules should prepend, got %v", got[0]["outbound"])
	}
}

// --- TLS Config ---

func TestBuildTLSConfig_WithCert(t *testing.T) {
	nc := &panel.NodeConfig{ServerName: "example.com"}
	tls := buildTLSConfig(testNodeSpec(nc), kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, tls, "enabled", true)
	assertMapValue(t, tls, "server_name", "example.com")
	assertMapValue(t, tls, "certificate", []string{"CERT"})
	assertMapValue(t, tls, "key", []string{"KEY"})
}

func TestBuildTLSConfig_NoCert(t *testing.T) {
	nc := &panel.NodeConfig{ServerName: "example.com"}
	tls := buildTLSConfig(testNodeSpec(nc), kernel.TLSCert{})
	if tls != nil {
		t.Fatalf("expected nil tls config when cert paths are empty, got %+v", tls)
	}
}

func TestBuildTLSConfig_FallbackToHost(t *testing.T) {
	nc := &panel.NodeConfig{Host: "fallback.com"}
	tls := buildTLSConfig(testNodeSpec(nc), kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, tls, "server_name", "fallback.com")
}

func TestBuildTLSConfig_TLSSettingsOverride(t *testing.T) {
	nc := &panel.NodeConfig{
		ServerName: "original.com",
		TLSSettings: map[string]interface{}{
			"server_name": "override.com",
		},
	}
	tls := buildTLSConfig(testNodeSpec(nc), kernel.TLSCert{CertPEM: []byte("CERT"), KeyPEM: []byte("KEY")})
	assertMapValue(t, tls, "server_name", "override.com")
}

// --- Transport ---

func TestApplyTransport_TCP(t *testing.T) {
	base := M{}
	nc := &panel.NodeConfig{Network: "tcp"}
	applyTransport(base, testNodeSpec(nc))
	if _, exists := base["transport"]; exists {
		t.Error("tcp should not add transport")
	}
}

func TestApplyTransport_Empty(t *testing.T) {
	base := M{}
	nc := &panel.NodeConfig{Network: ""}
	applyTransport(base, testNodeSpec(nc))
	if _, exists := base["transport"]; exists {
		t.Error("empty network should not add transport")
	}
}

func TestApplyTransport_WS_MaxEarlyData(t *testing.T) {
	base := M{}
	nc := &panel.NodeConfig{
		Network: "ws",
		NetworkSettings: map[string]interface{}{
			"path":                   "/ws",
			"max_early_data":         2048,
			"early_data_header_name": "Sec-WebSocket-Protocol",
		},
	}
	applyTransport(base, testNodeSpec(nc))
	transport := base["transport"].(M)
	assertMapValue(t, transport, "max_early_data", 2048)
	assertMapValue(t, transport, "early_data_header_name", "Sec-WebSocket-Protocol")
}

// --- helpers ---

func assertMapValue(t *testing.T, m M, key string, expected interface{}) {
	t.Helper()
	val, ok := m[key]
	if !ok {
		t.Errorf("key %q not found in map", key)
		return
	}
	switch e := expected.(type) {
	case int:
		switch v := val.(type) {
		case int:
			if v != e {
				t.Errorf("%s: got %d, want %d", key, v, e)
			}
		case float64:
			if int(v) != e {
				t.Errorf("%s: got %v, want %d", key, v, e)
			}
		default:
			t.Errorf("%s: got %v (type %T), want %d", key, val, val, e)
		}
	default:
		if !reflect.DeepEqual(val, expected) {
			t.Errorf("%s: got %v, want %v", key, val, expected)
		}
	}
}

func TestExtractECHInbound(t *testing.T) {
	tests := []struct {
		name      string
		tls       map[string]interface{}
		expectNil bool
		expectKey []string
	}{
		{"no ech", map[string]interface{}{}, true, nil},
		{"disabled", map[string]interface{}{"ech": map[string]interface{}{"enabled": false}}, true, nil},
		{"enabled with key", map[string]interface{}{"ech": map[string]interface{}{
			"enabled": true,
			"key":     "-----BEGIN ECH KEYS-----\nABCD\n-----END ECH KEYS-----\n",
		}}, false, []string{"-----BEGIN ECH KEYS-----\nABCD\n-----END ECH KEYS-----\n"}},
		{"enabled with key_path", map[string]interface{}{"ech": map[string]interface{}{
			"enabled":  true,
			"key_path": "/etc/ech/keys.pem",
		}}, false, nil},
		{"enabled no key", map[string]interface{}{"ech": map[string]interface{}{"enabled": true}}, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := extractECHInbound(tt.tls)
			if tt.expectNil {
				if result != nil {
					t.Errorf("expected nil, got %v", result)
				}
				return
			}
			if result == nil {
				t.Fatal("expected non-nil result")
			}
			if result["enabled"] != true {
				t.Errorf("expected enabled=true, got %v", result["enabled"])
			}
			if tt.expectKey != nil {
				if !reflect.DeepEqual(result["key"], tt.expectKey) {
					t.Errorf("key: got %v, want %v", result["key"], tt.expectKey)
				}
			}
		})
	}
}

func TestCompilePanelRouteRule_GeoIPAndGeoSite(t *testing.T) {
	rules := []panel.RouteRule{
		{ID: 1, Match: []string{"geoip:private", "geosite:cn", "geoip:cn"}, Action: "block"},
	}
	route := buildRoutes(testRouteRules(rules), nil, nil)
	allRules := route["rules"].([]M)
	// 2 default private-IP rules + 1 geoip rule + 1 geosite rule.
	if len(allRules) != 4 {
		t.Fatalf("rules count: got %d, want 4", len(allRules))
	}
	geoips, ok := allRules[2]["geoip"].([]string)
	if !ok || len(geoips) != 2 || geoips[0] != "private" || geoips[1] != "cn" {
		t.Errorf("geoip rule: got %v, want [private cn]", allRules[2]["geoip"])
	}
	geosites, ok := allRules[3]["geosite"].([]string)
	if !ok || len(geosites) != 1 || geosites[0] != "cn" {
		t.Errorf("geosite rule: got %v, want [cn]", allRules[3]["geosite"])
	}
	for _, r := range allRules {
		if ds, ok := r["domain_suffix"].([]string); ok {
			for _, d := range ds {
				if d == "geoip:private" || d == "geosite:cn" {
					t.Errorf("geo entry leaked into domain_suffix: %v", ds)
				}
			}
		}
	}
}

// TestBuildConfigBlockAds covers the built-in ad-blocking rules (v1.0.5,
// stacked to three rule-sets in v1.0.7): with the .srs files present the
// config gains one rule_set reference and one local rule_set under route
// per file; a file that is missing is simply skipped, so a failed
// download can never take the node down (2026-11-27 incident).
func TestBuildConfigBlockAds(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
	}
	routeMap := func(cfg M) M {
		route, ok := cfg["route"].(M)
		if !ok {
			t.Fatal("missing route section")
		}
		return route
	}
	routeRules := func(cfg M) []M {
		rules, ok := routeMap(cfg)["rules"].([]M)
		if !ok {
			t.Fatal("missing route rules")
		}
		return rules
	}
	hasAdsRule := func(rules []M, tag string) bool {
		for _, r := range rules {
			if v, ok := r["rule_set"]; ok && v == tag {
				if v, ok := r["outbound"]; ok && v == "block" {
					return true
				}
			}
		}
		return false
	}
	tags := []string{"geosite-category-ads-all", "hagezi-normal", "chn-adrules"}

	// All three files present: 3 ads rules + 3 local rule_sets under
	// route, placed after the two private-IP blocks.
	dir := t.TempDir()
	for _, file := range []string{"geosite-category-ads-all.srs", "hagezi-normal.srs", "chn-adrules.srs"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte("fake-srs"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	kcfg := config.KernelConfig{LogLevel: "info", BlockAds: true, GeoDataDir: dir}
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	rules := routeRules(cfg)
	if len(rules) != 5 {
		t.Fatalf("rules: got %d, want 5 (2 private blocks + 3 ads)", len(rules))
	}
	for _, tag := range tags {
		if !hasAdsRule(rules, tag) {
			t.Fatalf("ads rule missing for %s: %+v", tag, rules)
		}
	}
	route := routeMap(cfg)
	rs, ok := route["rule_set"].([]M)
	if !ok || len(rs) != 3 {
		t.Fatalf("route.rule_set: got %#v, want 3 entries", route["rule_set"])
	}
	for i, tag := range tags {
		assertMapValue(t, rs[i], "tag", tag)
		assertMapValue(t, rs[i], "type", "local")
		assertMapValue(t, rs[i], "format", "binary")
	}
	assertMapValue(t, rs[0], "path", filepath.Join(dir, "geosite-category-ads-all.srs"))
	assertMapValue(t, rs[1], "path", filepath.Join(dir, "hagezi-normal.srs"))
	assertMapValue(t, rs[2], "path", filepath.Join(dir, "chn-adrules.srs"))
	if _, ok := cfg["rule_set"]; ok {
		t.Fatal("top-level rule_set emitted (must live under route)")
	}

	// Only one file present: only its rule, the others skipped.
	partialDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(partialDir, "geosite-category-ads-all.srs"), []byte("fake-srs"), 0o600); err != nil {
		t.Fatal(err)
	}
	kcfg = config.KernelConfig{LogLevel: "info", BlockAds: true, GeoDataDir: partialDir}
	cfg = buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	rules = routeRules(cfg)
	if len(rules) != 3 {
		t.Fatalf("rules with one data file: got %d, want 3 (2 private blocks + 1 ads)", len(rules))
	}
	if !hasAdsRule(rules, "geosite-category-ads-all") {
		t.Fatalf("ads rule missing for the present file: %+v", rules)
	}
	if hasAdsRule(rules, "hagezi-normal") || hasAdsRule(rules, "chn-adrules") {
		t.Fatal("ads rule emitted for a missing data file")
	}
	rs, ok = routeMap(cfg)["rule_set"].([]M)
	if !ok || len(rs) != 1 {
		t.Fatalf("route.rule_set: got %#v, want 1 entry", routeMap(cfg)["rule_set"])
	}

	// Files missing: no rule, no rule_set, no error.
	emptyDir := t.TempDir()
	kcfg = config.KernelConfig{LogLevel: "info", BlockAds: true, GeoDataDir: emptyDir}
	cfg = buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	rules = routeRules(cfg)
	if len(rules) != 2 {
		t.Fatalf("rules without data files: got %d, want 2 (private blocks only)", len(rules))
	}
	for _, tag := range tags {
		if hasAdsRule(rules, tag) {
			t.Fatalf("ads rule emitted for %s without its data file", tag)
		}
	}
	if _, ok := cfg["rule_set"]; ok {
		t.Fatal("top-level rule_set emitted (must live under route)")
	}
	if _, ok := routeMap(cfg)["rule_set"]; ok {
		t.Fatal("route.rule_set emitted without its data files")
	}

	// Flag off: nothing, even with the files present.
	kcfg = config.KernelConfig{LogLevel: "info", GeoDataDir: dir}
	cfg = buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	for _, tag := range tags {
		if hasAdsRule(routeRules(cfg), tag) {
			t.Fatalf("ads rule emitted for %s with BlockAds off", tag)
		}
	}
	if _, ok := cfg["route"].(M)["rule_set"]; ok {
		t.Fatal("route.rule_set emitted with BlockAds off")
	}
}

// TestBuildConfigBlockAdsRuleSetParses proves the BlockAds config is
// accepted end-to-end by the pinned sing-box: same option parse Start()
// makes, then box.New, which loads the local .srs rule-sets into the
// router. The fixture is the real upstream .srs (testdata/), copied
// under all three stacked file names, so a malformed rule_set
// declaration or a broken file format fails here — not on a live node.
// (The real hagezi/AdRules files are 1.4/1.9 MB and are not fixtures;
// what this proves is the config shape with three local rule_sets.
// Both real files were verified separately to parse and match with the
// pinned fork's sing-box code, 2026-11-27.)
func TestBuildConfigBlockAdsRuleSetParses(t *testing.T) {
	nc := &panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
	}
	dir := t.TempDir()
	fixture, err := os.ReadFile(filepath.Join("testdata", "geosite-category-ads-all.srs"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	for _, file := range []string{"geosite-category-ads-all.srs", "hagezi-normal.srs", "chn-adrules.srs"} {
		if err := os.WriteFile(filepath.Join(dir, file), fixture, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	kcfg := config.KernelConfig{LogLevel: "info", BlockAds: true, GeoDataDir: dir}
	cfg := buildConfig(kcfg, testNodeSpec(nc), testUsers, kernel.TLSCert{})
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = include.Context(ctx)
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		t.Fatalf("parse sing-box options: %v", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("box.New with ads rule-set: %v", err)
	}
	_ = instance.Close()
}

// --- v1.0.8 route-block rules ---

func blockTestNodeSpec() *model.NodeSpec {
	return testNodeSpec(&panel.NodeConfig{
		Protocol:   "shadowsocks",
		ServerPort: 111,
		Cipher:     "aes-128-gcm",
	})
}

func blockRouteRules(t *testing.T, cfg M) []M {
	t.Helper()
	route, ok := cfg["route"].(M)
	if !ok {
		t.Fatal("missing route section")
	}
	rules, ok := route["rules"].([]M)
	if !ok {
		t.Fatal("missing route rules")
	}
	return rules
}

func blockRuleSets(t *testing.T, cfg M) []M {
	t.Helper()
	route, ok := cfg["route"].(M)
	if !ok {
		t.Fatal("missing route section")
	}
	rs, ok := route["rule_set"].([]M)
	if !ok {
		return nil
	}
	return rs
}

func findBlockRule(rules []M, pred func(M) bool) (M, bool) {
	for _, r := range rules {
		if pred(r) {
			return r, true
		}
	}
	return nil, false
}

func hasRuleSetRule(rules []M, tag string) bool {
	_, ok := findBlockRule(rules, func(r M) bool {
		return r["rule_set"] == tag && r["outbound"] == "block"
	})
	return ok
}

// writeBlockFixture copies a committed real .srs fixture from testdata/
// into dir under its real file name.
func writeBlockFixture(t *testing.T, dir, file string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		t.Fatalf("read fixture %s: %v", file, err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

var blockAllFiles = []string{
	"geosite-category-ads-all.srs", "hagezi-normal.srs", "chn-adrules.srs",
	"geosite-category-public-tracker.srs", "geosite-category-pt.srs",
	"geosite-category-ipfs.srs", "geosite-category-antivirus.srs",
	"geosite-category-vpnservices.srs",
}

func blockAllKcfg(dir string) config.KernelConfig {
	return config.KernelConfig{
		LogLevel: "info", GeoDataDir: dir,
		BlockAds: true, BlockBTProto: true, BlockPTTracker: true,
		BlockSMTP: true, BlockAntivirus: true, BlockCompetitor: true,
		BlockAbuse: true,
	}
}

// TestBuildConfigBlockRules covers the v1.0.8 built-in route-block
// rules at the buildConfig level: each rule present when on (+ data
// ready for category rules), absent when off, absent when on but its
// data files are missing (never-brick: the node still builds), and
// the data-free rules (smtp/abuse/bt-proto) present with no data
// files at all. It also pins the combined route["rule_set"] (ads +
// block sets together, single assignment) and the rule order after
// the private blocks.
func TestBuildConfigBlockRules(t *testing.T) {
	// All on + all data files present: 2 private blocks + 3 ads +
	// 1 bt-proto + 3 pt-tracker + 1 smtp + 1 antivirus +
	// 1 competitor + 1 abuse = 13 rules, in that order.
	dir := t.TempDir()
	adsFixture, err := os.ReadFile(filepath.Join("testdata", "geosite-category-ads-all.srs"))
	if err != nil {
		t.Fatalf("read ads fixture: %v", err)
	}
	for _, file := range []string{"geosite-category-ads-all.srs", "hagezi-normal.srs", "chn-adrules.srs"} {
		if err := os.WriteFile(filepath.Join(dir, file), adsFixture, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{
		"geosite-category-public-tracker.srs", "geosite-category-pt.srs",
		"geosite-category-ipfs.srs", "geosite-category-antivirus.srs",
		"geosite-category-vpnservices.srs",
	} {
		writeBlockFixture(t, dir, file)
	}
	cfg := buildConfig(blockAllKcfg(dir), blockTestNodeSpec(), testUsers, kernel.TLSCert{})
	rules := blockRouteRules(t, cfg)
	if len(rules) != 13 {
		t.Fatalf("rules: got %d, want 13 (2 private + 3 ads + 1 bt + 3 pt + 1 smtp + 1 av + 1 competitor + 1 abuse)", len(rules))
	}
	// Order after the private blocks: ads (2-4), bt-proto (5),
	// pt-tracker (6-8), smtp (9), antivirus (10), competitor (11),
	// abuse (12).
	for i, tag := range []string{"geosite-category-ads-all", "hagezi-normal", "chn-adrules"} {
		if rules[2+i]["rule_set"] != tag || rules[2+i]["outbound"] != "block" {
			t.Fatalf("ads rule at %d: got %+v, want rule_set %s block", 2+i, rules[2+i], tag)
		}
	}
	if rules[5]["protocol"] != "bittorrent" || rules[5]["outbound"] != "block" {
		t.Fatalf("bt-proto rule at 5: got %+v", rules[5])
	}
	for i, tag := range []string{"geosite-category-public-tracker", "geosite-category-pt", "geosite-category-ipfs"} {
		if rules[6+i]["rule_set"] != tag || rules[6+i]["outbound"] != "block" {
			t.Fatalf("pt-tracker rule at %d: got %+v, want rule_set %s block", 6+i, rules[6+i], tag)
		}
	}
	if rules[9]["port"] != 25 || rules[9]["outbound"] != "block" {
		t.Fatalf("smtp rule at 9: got %+v, want port 25 block", rules[9])
	}
	if rules[10]["rule_set"] != "geosite-category-antivirus" || rules[10]["outbound"] != "block" {
		t.Fatalf("antivirus rule at 10: got %+v", rules[10])
	}
	if rules[11]["rule_set"] != "geosite-category-vpnservices" || rules[11]["outbound"] != "block" {
		t.Fatalf("competitor rule at 11: got %+v", rules[11])
	}
	if _, ok := rules[12]["domain_suffix"]; !ok {
		t.Fatalf("abuse rule at 12: got %+v, want domain_suffix", rules[12])
	}
	if _, ok := rules[12]["domain_regex"]; !ok {
		t.Fatalf("abuse rule at 12: got %+v, want domain_regex", rules[12])
	}
	if rules[12]["outbound"] != "block" {
		t.Fatalf("abuse rule at 12: got %+v, want outbound block", rules[12])
	}
	// Combined route["rule_set"]: 3 ads + 3 pt + 1 av + 1 competitor.
	sets := blockRuleSets(t, cfg)
	if len(sets) != 8 {
		t.Fatalf("route.rule_set: got %d entries, want 8 (3 ads + 3 pt + 1 av + 1 competitor)", len(sets))
	}
	wantTags := []string{
		"geosite-category-ads-all", "hagezi-normal", "chn-adrules",
		"geosite-category-public-tracker", "geosite-category-pt", "geosite-category-ipfs",
		"geosite-category-antivirus", "geosite-category-vpnservices",
	}
	for i, tag := range wantTags {
		assertMapValue(t, sets[i], "tag", tag)
		assertMapValue(t, sets[i], "type", "local")
		assertMapValue(t, sets[i], "format", "binary")
	}
	if _, ok := cfg["rule_set"]; ok {
		t.Fatal("top-level rule_set emitted (must live under route)")
	}
	// BT-proto turns sniffing on (JSON field "sniff", not
	// "sniff_enabled").
	inbounds := cfg["inbounds"].([]M)
	if inbounds[0]["sniff"] != true {
		t.Fatalf("inbound sniff: got %v, want true with BlockBTProto on", inbounds[0]["sniff"])
	}
	if _, ok := inbounds[0]["sniff_override_destination"]; ok {
		t.Fatal("sniff_override_destination must never be set")
	}

	// All off: only the private blocks, no rule_set, no sniff.
	cfg = buildConfig(config.KernelConfig{LogLevel: "info", GeoDataDir: dir}, blockTestNodeSpec(), testUsers, kernel.TLSCert{})
	rules = blockRouteRules(t, cfg)
	if len(rules) != 2 {
		t.Fatalf("rules with all toggles off: got %d, want 2 (private blocks only)", len(rules))
	}
	if _, ok := cfg["route"].(M)["rule_set"]; ok {
		t.Fatal("route.rule_set emitted with all toggles off")
	}
	if _, ok := cfg["rule_set"]; ok {
		t.Fatal("top-level rule_set emitted with all toggles off")
	}
	if _, ok := cfg["inbounds"].([]M)[0]["sniff"]; ok {
		t.Fatal("sniff emitted with BlockBTProto off")
	}

	// All on but NO data files at all (never-brick): only the
	// data-free rules survive — bt-proto, smtp, abuse — and the
	// node still builds with no rule_set.
	emptyDir := t.TempDir()
	cfg = buildConfig(blockAllKcfg(emptyDir), blockTestNodeSpec(), testUsers, kernel.TLSCert{})
	rules = blockRouteRules(t, cfg)
	if len(rules) != 5 {
		t.Fatalf("rules without data files: got %d, want 5 (2 private + bt + smtp + abuse)", len(rules))
	}
	if rules[2]["protocol"] != "bittorrent" {
		t.Fatalf("bt-proto rule missing without data files: %+v", rules[2])
	}
	if rules[3]["port"] != 25 {
		t.Fatalf("smtp rule missing without data files: %+v", rules[3])
	}
	if _, ok := rules[4]["domain_suffix"]; !ok {
		t.Fatalf("abuse rule missing without data files: %+v", rules[4])
	}
	for _, tag := range wantTags {
		if hasRuleSetRule(rules, tag) {
			t.Fatalf("category rule emitted for %s without its data file", tag)
		}
	}
	if _, ok := cfg["route"].(M)["rule_set"]; ok {
		t.Fatal("route.rule_set emitted without data files")
	}
	if cfg["inbounds"].([]M)[0]["sniff"] != true {
		t.Fatal("sniff missing with BlockBTProto on (no data files)")
	}

	// Only BlockPTTracker on, only one tracker file present: only
	// its rule and set.
	partialDir := t.TempDir()
	writeBlockFixture(t, partialDir, "geosite-category-pt.srs")
	cfg = buildConfig(config.KernelConfig{LogLevel: "info", BlockPTTracker: true, GeoDataDir: partialDir}, blockTestNodeSpec(), testUsers, kernel.TLSCert{})
	rules = blockRouteRules(t, cfg)
	if len(rules) != 3 {
		t.Fatalf("rules with one tracker file: got %d, want 3 (2 private + 1 pt)", len(rules))
	}
	if !hasRuleSetRule(rules, "geosite-category-pt") {
		t.Fatalf("pt rule missing for the present file: %+v", rules)
	}
	if hasRuleSetRule(rules, "geosite-category-public-tracker") || hasRuleSetRule(rules, "geosite-category-ipfs") {
		t.Fatal("pt rule emitted for a missing tracker file")
	}
	sets = blockRuleSets(t, cfg)
	if len(sets) != 1 {
		t.Fatalf("route.rule_set: got %d entries, want 1", len(sets))
	}
	assertMapValue(t, sets[0], "tag", "geosite-category-pt")
	assertMapValue(t, sets[0], "path", filepath.Join(partialDir, "geosite-category-pt.srs"))

	// BlockAntivirus on, file missing: no rule, no rule_set.
	cfg = buildConfig(config.KernelConfig{LogLevel: "info", BlockAntivirus: true, GeoDataDir: emptyDir}, blockTestNodeSpec(), testUsers, kernel.TLSCert{})
	if hasRuleSetRule(blockRouteRules(t, cfg), "geosite-category-antivirus") {
		t.Fatal("antivirus rule emitted without its data file")
	}
	if _, ok := cfg["route"].(M)["rule_set"]; ok {
		t.Fatal("route.rule_set emitted for antivirus without its data file")
	}

	// BlockCompetitor on, file present: one rule + one set.
	compDir := t.TempDir()
	writeBlockFixture(t, compDir, "geosite-category-vpnservices.srs")
	cfg = buildConfig(config.KernelConfig{LogLevel: "info", BlockCompetitor: true, GeoDataDir: compDir}, blockTestNodeSpec(), testUsers, kernel.TLSCert{})
	rules = blockRouteRules(t, cfg)
	if len(rules) != 3 {
		t.Fatalf("rules with competitor file: got %d, want 3 (2 private + 1 competitor)", len(rules))
	}
	if !hasRuleSetRule(rules, "geosite-category-vpnservices") {
		t.Fatalf("competitor rule missing: %+v", rules)
	}
	sets = blockRuleSets(t, cfg)
	if len(sets) != 1 {
		t.Fatalf("route.rule_set: got %d entries, want 1", len(sets))
	}
	assertMapValue(t, sets[0], "tag", "geosite-category-vpnservices")

	// BlockSMTP on alone, no data files: port 25 block rule.
	cfg = buildConfig(config.KernelConfig{LogLevel: "info", BlockSMTP: true, GeoDataDir: emptyDir}, blockTestNodeSpec(), testUsers, kernel.TLSCert{})
	rules = blockRouteRules(t, cfg)
	if _, ok := findBlockRule(rules, func(r M) bool { return r["port"] == 25 && r["outbound"] == "block" }); !ok {
		t.Fatalf("smtp rule missing with BlockSMTP on: %+v", rules)
	}

	// BlockAbuse on alone, no data files: suffix + regex block rule.
	cfg = buildConfig(config.KernelConfig{LogLevel: "info", BlockAbuse: true, GeoDataDir: emptyDir}, blockTestNodeSpec(), testUsers, kernel.TLSCert{})
	rules = blockRouteRules(t, cfg)
	abuse, ok := findBlockRule(rules, func(r M) bool {
		_, hasSuffix := r["domain_suffix"]
		_, hasRegex := r["domain_regex"]
		return hasSuffix && hasRegex && r["outbound"] == "block"
	})
	if !ok {
		t.Fatalf("abuse rule missing with BlockAbuse on: %+v", rules)
	}
	if !reflect.DeepEqual(abuse["domain_suffix"], []string{"xunlei.com", "sandai.net"}) {
		t.Fatalf("abuse domain_suffix: got %v, want [xunlei.com sandai.net]", abuse["domain_suffix"])
	}
	if !reflect.DeepEqual(abuse["domain_regex"], blockAbuseDomainRegexes) {
		t.Fatalf("abuse domain_regex: got %v, want %v", abuse["domain_regex"], blockAbuseDomainRegexes)
	}

	// BlockBTProto on alone: protocol rule + sniff; off: neither.
	cfg = buildConfig(config.KernelConfig{LogLevel: "info", BlockBTProto: true, GeoDataDir: emptyDir}, blockTestNodeSpec(), testUsers, kernel.TLSCert{})
	rules = blockRouteRules(t, cfg)
	if _, ok := findBlockRule(rules, func(r M) bool { return r["protocol"] == "bittorrent" && r["outbound"] == "block" }); !ok {
		t.Fatalf("bt-proto rule missing with BlockBTProto on: %+v", rules)
	}
	if cfg["inbounds"].([]M)[0]["sniff"] != true {
		t.Fatal("sniff missing with BlockBTProto on")
	}
	cfg = buildConfig(config.KernelConfig{LogLevel: "info", GeoDataDir: emptyDir}, blockTestNodeSpec(), testUsers, kernel.TLSCert{})
	rules = blockRouteRules(t, cfg)
	if _, ok := findBlockRule(rules, func(r M) bool { return r["protocol"] == "bittorrent" }); ok {
		t.Fatal("bt-proto rule emitted with BlockBTProto off")
	}
	if _, ok := cfg["inbounds"].([]M)[0]["sniff"]; ok {
		t.Fatal("sniff emitted with BlockBTProto off")
	}
}

// TestBuildConfigBlockAbuseRegexes proves the two abuse regexes
// compile under Go regexp (RE2 — the engine sing-box uses) and match
// the intended domains, and that the domain_suffix entries match via
// suffix semantics (exact domain, or a subdomain of it).
func TestBuildConfigBlockAbuseRegexes(t *testing.T) {
	compiled := make([]*regexp.Regexp, 0, len(blockAbuseDomainRegexes))
	for _, re := range blockAbuseDomainRegexes {
		c, err := regexp.Compile(re)
		if err != nil {
			t.Fatalf("abuse regex %q does not compile under Go regexp: %v", re, err)
		}
		compiled = append(compiled, c)
	}
	// regex 0: the download-site list, bare or subdomain, listed TLDs only.
	for _, domain := range []string{"laomoe.com", "www.laomoe.com", "jiyou.cn", "sub.mm126.xyz", "0z.cc"} {
		if !compiled[0].MatchString(domain) {
			t.Errorf("abuse regex 0 should match %q", domain)
		}
	}
	for _, domain := range []string{"laomoe.org", "example.com"} {
		if compiled[0].MatchString(domain) {
			t.Errorf("abuse regex 0 should not match %q", domain)
		}
	}
	// NOTE: domain_regex is an unanchored Go regexp match (same in
	// sing-box as in xray), so "notlaomoe.com" and
	// "laomoe.com.evil.com" DO match via the "laomoe.com"
	// substring — that is the specified pattern's behaviour, not a
	// test failure; the domain_suffix rule carries the exact
	// domains for the precise match.
	// regex 1: pages.dev hosts.
	for _, domain := range []string{"flows.pages.dev", "miaoko.pages.dev", "x.flows.pages.dev"} {
		if !compiled[1].MatchString(domain) {
			t.Errorf("abuse regex 1 should match %q", domain)
		}
	}
	for _, domain := range []string{"flows.example.dev", "pages.dev", "flows.pages.com"} {
		if compiled[1].MatchString(domain) {
			t.Errorf("abuse regex 1 should not match %q", domain)
		}
	}
	// domain_suffix semantics: exact match or a dot-prefixed suffix.
	suffixMatch := func(domain, suffix string) bool {
		return domain == suffix || strings.HasSuffix(domain, "."+suffix)
	}
	for _, domain := range []string{"xunlei.com", "www.xunlei.com", "sandai.net", "dl.sandai.net"} {
		matched := false
		for _, suffix := range blockAbuseDomainSuffixes {
			if suffixMatch(domain, suffix) {
				matched = true
			}
		}
		if !matched {
			t.Errorf("domain_suffix should match %q", domain)
		}
	}
	for _, domain := range []string{"notxunlei.com", "xunlei.com.evil.com", "sandai.net.cn"} {
		for _, suffix := range blockAbuseDomainSuffixes {
			if suffixMatch(domain, suffix) {
				t.Errorf("domain_suffix should not match %q via %q", domain, suffix)
			}
		}
	}
}

// TestBuildConfigBlockRulesParse proves the full v1.0.8 block config
// is accepted end-to-end by the pinned sing-box: same option parse
// Start() makes, then box.New, which loads the local .srs rule-sets
// into the router. Fixtures are the real upstream .srs files
// (testdata/), so a malformed rule_set declaration, a broken file
// format, a bad port/protocol/regex field, or a bad sniff field
// fails here — not on a live node.
func TestBuildConfigBlockRulesParse(t *testing.T) {
	parse := func(t *testing.T, cfg M) {
		t.Helper()
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatalf("marshal config: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ctx = include.Context(ctx)
		opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
		if err != nil {
			t.Fatalf("parse sing-box options: %v", err)
		}
		instance, err := box.New(box.Options{Context: ctx, Options: opts})
		if err != nil {
			t.Fatalf("box.New with block rules: %v", err)
		}
		_ = instance.Close()
	}

	// All rules on + all eight fixtures present (3 ads + 5 block).
	dir := t.TempDir()
	adsFixture, err := os.ReadFile(filepath.Join("testdata", "geosite-category-ads-all.srs"))
	if err != nil {
		t.Fatalf("read ads fixture: %v", err)
	}
	for _, file := range []string{"geosite-category-ads-all.srs", "hagezi-normal.srs", "chn-adrules.srs"} {
		if err := os.WriteFile(filepath.Join(dir, file), adsFixture, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range blockAllFiles[3:] {
		writeBlockFixture(t, dir, file)
	}
	cfg := buildConfig(blockAllKcfg(dir), blockTestNodeSpec(), testUsers, kernel.TLSCert{})
	// The BT-proto parse case must prove the inbound sniffing fields
	// parse and construct: sniff present in the built inbound map.
	if cfg["inbounds"].([]M)[0]["sniff"] != true {
		t.Fatal("inbound sniff missing in the all-on parse config")
	}
	parse(t, cfg)

	// Partial case: all toggles on but only one tracker file present
	// — the missing categories are skipped, the node still builds.
	partialDir := t.TempDir()
	writeBlockFixture(t, partialDir, "geosite-category-pt.srs")
	cfg = buildConfig(blockAllKcfg(partialDir), blockTestNodeSpec(), testUsers, kernel.TLSCert{})
	if len(blockRuleSets(t, cfg)) != 1 {
		t.Fatalf("route.rule_set in partial case: got %d entries, want 1", len(blockRuleSets(t, cfg)))
	}
	parse(t, cfg)

	// Data-free rules only (bt-proto + smtp + abuse, no files at
	// all): the port/protocol/regex fields and the sniff field must
	// still parse and construct.
	emptyDir := t.TempDir()
	cfg = buildConfig(blockAllKcfg(emptyDir), blockTestNodeSpec(), testUsers, kernel.TLSCert{})
	if cfg["inbounds"].([]M)[0]["sniff"] != true {
		t.Fatal("inbound sniff missing in the data-free parse config")
	}
	parse(t, cfg)
}
