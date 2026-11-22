package model

import (
	"strings"
	"testing"
)

func TestValidateCustomOutbounds(t *testing.T) {
	tests := []struct {
		name      string
		outbounds []OutboundConfig
		kernel    string
		wantErr   string
	}{
		{
			name: "valid chain",
			outbounds: []OutboundConfig{
				{Tag: "warp", Protocol: "wireguard", Settings: map[string]any{"server": "1.1.1.1", "server_port": 2408, "private_key": "pk"}},
				{Tag: "proxy", Protocol: "socks", ProxyTag: "warp", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
			},
			kernel: "singbox",
		},
		{
			name:      "valid native vmess settings preserved",
			outbounds: []OutboundConfig{{Tag: "vmess-native", Protocol: "vmess", Settings: map[string]any{"vnext": []any{map[string]any{"address": "1.1.1.1", "port": 443}}}}},
			kernel:    "xray",
		},
		{
			name:      "missing tag",
			outbounds: []OutboundConfig{{Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].tag is required",
		},
		{
			name:      "missing protocol",
			outbounds: []OutboundConfig{{Tag: "proxy", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].protocol is required",
		},
		{
			name: "duplicate tag",
			outbounds: []OutboundConfig{
				{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}},
				{Tag: "proxy", Protocol: "http", Settings: map[string]any{"server": "3.3.3.3", "server_port": 8080}},
			},
			wantErr: `custom_outbounds[1].tag duplicates "proxy"`,
		},
		{
			name:      "self proxy tag",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", ProxyTag: "proxy", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].proxy_tag must not reference itself",
		},
		{
			name:      "unknown proxy tag",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", ProxyTag: "missing", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   `custom_outbounds[0].proxy_tag references unknown outbound "missing"`,
		},
		{
			name:      "built-in proxy tag allowed",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", ProxyTag: "direct", Settings: map[string]any{"server": "2.2.2.2", "server_port": 1080}}},
		},
		{
			name:      "unsupported protocol for kernel",
			outbounds: []OutboundConfig{{Tag: "hy2", Protocol: "hysteria2", Settings: map[string]any{"server": "2.2.2.2", "server_port": 8443}}},
			kernel:    "xray",
			wantErr:   `custom_outbounds[0].protocol "hysteria2" is not supported by kernel "xray"`,
		},
		{
			name:      "missing settings",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks"}},
			wantErr:   "custom_outbounds[0].settings is required",
		},
		{
			name:      "reserved snake case key in settings",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"proxy_tag": "bad", "server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].settings.proxy_tag is reserved",
		},
		{
			name:      "reserved camel case key in settings",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"proxyTag": "bad", "server": "2.2.2.2", "server_port": 1080}}},
			wantErr:   "custom_outbounds[0].settings.proxyTag is reserved",
		},
		{
			name:      "invalid server_port",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "server_port": 70000}}},
			wantErr:   "custom_outbounds[0].settings.server_port must be between 1 and 65535",
		},
		{
			name:      "invalid camel case serverPort",
			outbounds: []OutboundConfig{{Tag: "proxy", Protocol: "socks", Settings: map[string]any{"server": "2.2.2.2", "serverPort": 70000}}},
			wantErr:   "custom_outbounds[0].settings.serverPort must be between 1 and 65535",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCustomOutboundsForKernel(tc.outbounds, tc.kernel, nil)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
			if tc.wantErr != "" {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("unexpected error: %v", err)
				}
			}
		})
	}
}

func TestValidateCustomOutbounds_DeepFields(t *testing.T) {
	// Regression test for B16: settings used to pass through almost
	// verbatim, so a missing server/uuid/password only failed later
	// inside the kernel (or silently misbehaved).
	validUUID := "550e8400-e29b-41d4-a716-446655440000"
	cases := []struct {
		name     string
		outbound OutboundConfig
		kernel   string
		wantErr  string
	}{
		{"valid flat vmess", OutboundConfig{Tag: "v", Protocol: "vmess", Settings: map[string]any{"server": "example.com", "server_port": 443, "uuid": validUUID}}, "singbox", ""},
		{"vmess missing uuid", OutboundConfig{Tag: "v", Protocol: "vmess", Settings: map[string]any{"server": "example.com", "server_port": 443}}, "singbox", "settings.uuid is required"},
		{"vmess bad uuid", OutboundConfig{Tag: "v", Protocol: "vmess", Settings: map[string]any{"server": "example.com", "server_port": 443, "uuid": "not-a-uuid"}}, "singbox", "not a valid UUID"},
		{"vmess missing port", OutboundConfig{Tag: "v", Protocol: "vmess", Settings: map[string]any{"server": "example.com", "uuid": validUUID}}, "singbox", "server_port is required"},
		{"ss missing method", OutboundConfig{Tag: "s", Protocol: "shadowsocks", Settings: map[string]any{"server": "1.1.1.1", "server_port": 8388, "password": "pw"}}, "singbox", "settings.method is required"},
		{"ss with cipher ok", OutboundConfig{Tag: "s", Protocol: "shadowsocks", Settings: map[string]any{"server": "1.1.1.1", "server_port": 8388, "cipher": "aes-256-gcm", "password": "pw"}}, "singbox", ""},
		{"wireguard missing key", OutboundConfig{Tag: "w", Protocol: "wireguard", Settings: map[string]any{"server": "1.1.1.1", "server_port": 51820}}, "singbox", "private_key is required"},
		{"bad server hostname", OutboundConfig{Tag: "s", Protocol: "socks", Settings: map[string]any{"server": "exa mple.com", "server_port": 1080}}, "singbox", "not a valid hostname"},
		{"settings type reserved", OutboundConfig{Tag: "s", Protocol: "socks", Settings: map[string]any{"server": "1.1.1.1", "server_port": 1080, "type": "direct"}}, "singbox", "settings.type is reserved"},
		{"native xray vmess still ok", OutboundConfig{Tag: "v", Protocol: "vmess", Settings: map[string]any{"vnext": []any{map[string]any{"address": "1.1.1.1", "port": 443}}}}, "xray", ""},
		{"native shape rejected for singbox", OutboundConfig{Tag: "v", Protocol: "vmess", Settings: map[string]any{"vnext": []any{map[string]any{"address": "1.1.1.1", "port": 443}}}}, "singbox", "settings.server is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCustomOutboundsForKernel([]OutboundConfig{tc.outbound}, tc.kernel, nil)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
			if tc.wantErr != "" {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("unexpected error: %v", err)
				}
			}
		})
	}
}

// TestValidateWireGuardPeerEndpoints covers the audit finding that a
// malformed wireguard peer endpoint port was silently swallowed by the
// sing-box converter (port became 0); the model layer must reject it.
func TestValidateWireGuardPeerEndpoints(t *testing.T) {
	flat := func(peers any) []OutboundConfig {
		return []OutboundConfig{{Tag: "w", Protocol: "wireguard", Settings: map[string]any{
			"server": "1.1.1.1", "server_port": 51820, "private_key": "pk", "peers": peers,
		}}}
	}
	cases := []struct {
		name      string
		outbounds []OutboundConfig
		wantErr   string
	}{
		{
			name:      "valid endpoint",
			outbounds: flat([]any{map[string]any{"endpoint": "10.0.0.1:51820"}}),
		},
		{
			name:      "valid ipv6 endpoint",
			outbounds: flat([]any{map[string]any{"endpoint": "[2001:db8::1]:51820"}}),
		},
		{
			name:      "peer without endpoint skipped",
			outbounds: flat([]any{map[string]any{"address": "10.0.0.1", "port": 51820}}),
		},
		{
			name:      "non-numeric port",
			outbounds: flat([]any{map[string]any{"endpoint": "10.0.0.1:https"}}),
			wantErr:   "peers[0].endpoint port",
		},
		{
			name:      "port out of range",
			outbounds: flat([]any{map[string]any{"endpoint": "10.0.0.1:70000"}}),
			wantErr:   "peers[0].endpoint port",
		},
		{
			name:      "missing port",
			outbounds: flat([]any{map[string]any{"endpoint": "10.0.0.1"}}),
			wantErr:   "is not a valid host:port",
		},
		{
			name:      "empty host",
			outbounds: flat([]any{map[string]any{"endpoint": ":51820"}}),
			wantErr:   "empty host",
		},
		{
			name:      "endpoint not a string",
			outbounds: flat([]any{map[string]any{"endpoint": 51820}}),
			wantErr:   "must be a non-empty host:port string",
		},
		{
			name:      "peers not a list",
			outbounds: flat("10.0.0.1:51820"),
			wantErr:   "settings.peers must be a list",
		},
		{
			name: "native peers-only shape validated",
			outbounds: []OutboundConfig{{Tag: "w", Protocol: "wireguard", Settings: map[string]any{
				"private_key": "pk",
				"peers":       []any{map[string]any{"endpoint": "10.0.0.1:abc"}},
			}}},
			wantErr: "peers[0].endpoint port",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateCustomOutbounds(tc.outbounds)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("expected no error, got %v", err)
			}
			if tc.wantErr != "" {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("unexpected error: %v", err)
				}
			}
		})
	}
}
