package singbox

import (
	"testing"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

func TestCompilePanelRouteRule_DNS(t *testing.T) {
	// A dns action without a target must NOT reference the never-defined
	// "dns-out" outbound; it falls back to direct (mirroring xray).
	rules := compilePanelRouteRule(model.RouteRule{ID: 1, Match: []string{"example.com"}, Action: "dns"})
	if len(rules) != 1 {
		t.Fatalf("rules = %d, want 1", len(rules))
	}
	if rules[0]["outbound"] != "direct" {
		t.Fatalf("dns without target outbound = %v, want direct", rules[0]["outbound"])
	}

	// With an explicit target, the target is used.
	rules = compilePanelRouteRule(model.RouteRule{ID: 2, Match: []string{"example.com"}, Action: "dns", ActionValue: "dns-server"})
	if rules[0]["outbound"] != "dns-server" {
		t.Fatalf("dns with target outbound = %v, want dns-server", rules[0]["outbound"])
	}
}

func TestBuildInbound_Hysteria2ProtocolString(t *testing.T) {
	// Protocols() advertises "hysteria2", so the literal string must
	// build a hysteria2 inbound even when Version is unset — not nil
	// (which buildConfig would silently drop, starting a node with no
	// inbound at all).
	nc := &panel.NodeConfig{Protocol: "hysteria2", ServerPort: 443}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if inbound == nil {
		t.Fatal("buildInbound(hysteria2) = nil, want a hysteria2 inbound")
	}
	if inbound["type"] != "hysteria2" {
		t.Fatalf("inbound type = %v, want hysteria2", inbound["type"])
	}

	// The plain "hysteria" protocol still selects v2 when Version == 2.
	nc2 := &panel.NodeConfig{Protocol: "hysteria", ServerPort: 443, Version: 2}
	inbound = buildInbound(testNodeSpec(nc2), testUsers, kernel.TLSCert{})
	if inbound == nil || inbound["type"] != "hysteria2" {
		t.Fatalf("buildInbound(hysteria, Version=2) type = %v, want hysteria2", inbound["type"])
	}
}

func TestApplyTransport_WS_HostPriority(t *testing.T) {
	// Unified rule with xray: an explicit Host header wins over the host
	// field; the host field only fills in a missing Host.
	t.Run("explicit Host header wins", func(t *testing.T) {
		base := M{}
		nc := &panel.NodeConfig{
			Network: "ws",
			NetworkSettings: map[string]interface{}{
				"path":    "/ws",
				"host":    "field.example",
				"headers": map[string]interface{}{"Host": "header.example"},
			},
		}
		applyTransport(base, testNodeSpec(nc))
		headers := base["transport"].(M)["headers"].(M)
		if headers["Host"] != "header.example" {
			t.Fatalf("Host = %v, want header.example", headers["Host"])
		}
	})

	t.Run("host fills missing Host", func(t *testing.T) {
		base := M{}
		nc := &panel.NodeConfig{
			Network: "ws",
			NetworkSettings: map[string]interface{}{
				"path":    "/ws",
				"host":    "field.example",
				"headers": map[string]interface{}{"X-Custom": "1"},
			},
		}
		applyTransport(base, testNodeSpec(nc))
		headers := base["transport"].(M)["headers"].(M)
		if headers["Host"] != "field.example" || headers["X-Custom"] != "1" {
			t.Fatalf("headers = %v, want Host=field.example plus X-Custom", headers)
		}
	})

	t.Run("host alone becomes Host", func(t *testing.T) {
		base := M{}
		nc := &panel.NodeConfig{
			Network: "ws",
			NetworkSettings: map[string]interface{}{
				"path": "/ws",
				"host": "field.example",
			},
		}
		applyTransport(base, testNodeSpec(nc))
		headers := base["transport"].(M)["headers"].(M)
		if headers["Host"] != "field.example" {
			t.Fatalf("Host = %v, want field.example", headers["Host"])
		}
	})
}

func TestOutboundConfigToSingboxDetour(t *testing.T) {
	// sing-box chains outbounds via "detour"; the panel field is
	// ProxyTag. The converter used to emit "proxy_tag", which sing-box
	// does not define, so chained outbounds silently went direct.
	out := outboundConfigToSingbox(model.OutboundConfig{
		Tag:      "chain",
		Protocol: "socks",
		Settings: map[string]any{"server": "127.0.0.1", "server_port": 1080},
		ProxyTag: "upstream",
	})
	if out["detour"] != "upstream" {
		t.Fatalf("detour = %v, want upstream", out["detour"])
	}
	if _, ok := out["proxy_tag"]; ok {
		t.Fatalf("outbound must not contain proxy_tag: %v", out)
	}
}

func TestBuildInboundProxyProtocolAndListenIP(t *testing.T) {
	// The panel proxy-protocol setting must reach the inbound as
	// ListenOptions.proxy_protocol (it used to be commented out), and
	// a configured listen IP must replace the "::" default (mirroring
	// the xray kernel).
	nc := &panel.NodeConfig{
		Protocol:            "vmess",
		ServerPort:          443,
		ListenIP:            "192.0.2.1",
		AcceptProxyProtocol: true,
	}
	inbound := buildInbound(testNodeSpec(nc), testUsers, kernel.TLSCert{})
	if inbound == nil {
		t.Fatal("buildInbound(vmess) = nil")
	}
	if inbound["proxy_protocol"] != true {
		t.Fatalf("proxy_protocol = %v, want true", inbound["proxy_protocol"])
	}
	if inbound["listen"] != "192.0.2.1" {
		t.Fatalf("listen = %v, want 192.0.2.1", inbound["listen"])
	}

	// Defaults: no proxy protocol key, listen "::".
	nc2 := &panel.NodeConfig{Protocol: "vmess", ServerPort: 443}
	inbound = buildInbound(testNodeSpec(nc2), testUsers, kernel.TLSCert{})
	if _, ok := inbound["proxy_protocol"]; ok {
		t.Fatalf("proxy_protocol must be omitted when disabled: %v", inbound)
	}
	if inbound["listen"] != "::" {
		t.Fatalf("listen = %v, want ::", inbound["listen"])
	}
}

func TestValidateSingboxTransport(t *testing.T) {
	// Transports with no implementation in the pinned sing-box fork
	// (kcp is the known gap; xhttp/splithttp likewise) must be rejected
	// with a clear error instead of an unloadable config.
	for _, net := range []string{"kcp", "xhttp", "splithttp", "mkcp"} {
		if err := validateSingboxTransport(&model.NodeSpec{Network: net}); err == nil {
			t.Fatalf("network %q: expected error, got nil", net)
		}
	}
	for _, net := range []string{"", "tcp", "ws", "http", "h2", "httpupgrade", "grpc", "quic"} {
		if err := validateSingboxTransport(&model.NodeSpec{Network: net}); err != nil {
			t.Fatalf("network %q: unexpected error %v", net, err)
		}
	}
}

// TestBuildInboundPanelWildcardKeepsDualStack guards the v1.0.3
// regression: the panel hardcodes listen_ip="0.0.0.0" for every node,
// and honoring it literally bound IPv4 only, dropping IPv6 on all
// sing-box inbounds. The wildcard must stay "::" (dual-stack), while
// a specific listen address is still honored.
func TestBuildInboundPanelWildcardKeepsDualStack(t *testing.T) {
	users := []model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"}}
	nc := &model.NodeSpec{
		Protocol:   "vless",
		ServerPort: 443,
		ListenIP:   "0.0.0.0",
	}
	inbound := buildInbound(nc, users, kernel.TLSCert{})
	if inbound["listen"] != "::" {
		t.Fatalf("listen = %v, want :: for the panel 0.0.0.0 wildcard", inbound["listen"])
	}
}
