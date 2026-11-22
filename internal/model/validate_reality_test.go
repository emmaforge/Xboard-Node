package model

import (
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/panel"
)

// TestNodeSpecFromPanelValidated_RealityRequiresPrivateKey covers the
// audit finding that a Reality node without tls_settings.private_key
// passed validation and only failed later as an opaque kernel start
// error.
func TestNodeSpecFromPanelValidated_RealityRequiresPrivateKey(t *testing.T) {
	base := func() *panel.NodeConfig {
		return &panel.NodeConfig{
			Protocol:   "vless",
			ServerPort: 443,
			TLS:        2,
		}
	}
	kcfg := config.KernelConfig{Type: "xray"}

	nc := base()
	nc.TLSSettings = map[string]any{"dest": "example.com:443"}
	if _, err := NodeSpecFromPanelValidated(nc, kcfg); err == nil ||
		!strings.Contains(err.Error(), "tls_settings.private_key") {
		t.Fatalf("missing private_key: err = %v, want a tls_settings.private_key error", err)
	}

	nc = base()
	nc.TLSSettings = map[string]any{"private_key": "  "}
	if _, err := NodeSpecFromPanelValidated(nc, kcfg); err == nil ||
		!strings.Contains(err.Error(), "tls_settings.private_key") {
		t.Fatalf("blank private_key: err = %v, want a tls_settings.private_key error", err)
	}

	nc = base()
	nc.TLSSettings = map[string]any{"private_key": "MHkCAQAwEAYHKoZIzj0CAQYFK4EEAC8"}
	if _, err := NodeSpecFromPanelValidated(nc, kcfg); err != nil {
		t.Fatalf("valid private_key: unexpected error %v", err)
	}

	// Plain TLS (mode 1) does not need a reality private key.
	nc = base()
	nc.TLS = 1
	if _, err := NodeSpecFromPanelValidated(nc, kcfg); err != nil {
		t.Fatalf("tls=1 without private_key: unexpected error %v", err)
	}
}
