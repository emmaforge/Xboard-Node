package xray

import (
	"context"
	"encoding/base64"
	"net"
	"strings"
	"testing"

	xrayCore "github.com/xtls/xray-core/core"
	xraystats "github.com/xtls/xray-core/features/stats"
	ss2022 "github.com/xtls/xray-core/proxy/shadowsocks_2022"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/panel"
)

// Regression test: a hot-added SS2022 user (toMemoryUser) must register
// the exact same key as a config-built client (buildShadowsocks).
// xray-core feeds MemoryAccount.Key verbatim into its password table,
// so when the hot path used the raw UUID the user could never
// authenticate until the next instance rebuild.
func TestSS2022UserKeyConsistentAcrossPaths(t *testing.T) {
	uuids := []string{
		"279d4f89-3a2c-488d-a67c-2d39a72acdde", // standard 36-char UUID
		"short",                                // shorter than any key size
		"a-uuid-that-is-longer-than-thirty-two-bytes-for-truncat", // longer than 32 bytes
	}
	for method, cfg := range ss2022Methods {
		for _, uuidStr := range uuids {
			user := model.UserSpec{ID: 7, UUID: uuidStr}
			nc := &model.NodeSpec{Protocol: "shadowsocks", Cipher: method, ServerKey: "server-key"}

			mu, err := toMemoryUser("shadowsocks", nc, user)
			if err != nil {
				t.Fatalf("toMemoryUser(%s) error = %v", method, err)
			}
			acct, ok := mu.Account.(*ss2022.MemoryAccount)
			if !ok {
				t.Fatalf("toMemoryUser(%s) account = %T, want *ss2022.MemoryAccount", method, mu.Account)
			}
			hotKey := acct.Key

			// Pin the derivation itself: base64 of the UUID bytes
			// zero-padded/truncated to the method's key size.
			raw := make([]byte, cfg.size)
			copy(raw, uuidStr)
			if want := base64.StdEncoding.EncodeToString(raw); hotKey != want {
				t.Fatalf("method %s uuid %q: hot key = %q, want %q", method, uuidStr, hotKey, want)
			}

			if method == "2022-blake3-chacha20-poly1305" {
				// The config path rejects multi-user chacha outright;
				// covered by TestBuildShadowsocksChachaMultiUserFailsFast.
				continue
			}
			inbound, err := buildShadowsocks(M{}, nc, []model.UserSpec{user})
			if err != nil {
				t.Fatalf("buildShadowsocks(%s) error = %v", method, err)
			}
			clients := inbound["settings"].(M)["clients"].([]M)
			if len(clients) != 1 {
				t.Fatalf("buildShadowsocks(%s) clients = %d, want 1", method, len(clients))
			}
			if got := clients[0]["password"]; got != hotKey {
				t.Fatalf("method %s uuid %q: config password = %v, hot key = %q — paths disagree", method, uuidStr, got, hotKey)
			}
		}
	}
}

// The chacha 2022 method cannot serve per-user clients in xray-core;
// the config build must say so clearly instead of surfacing an opaque
// core load error.
func TestBuildShadowsocksChachaMultiUserFailsFast(t *testing.T) {
	nc := &model.NodeSpec{Protocol: "shadowsocks", Cipher: "2022-blake3-chacha20-poly1305", ServerKey: "server-key"}
	users := []model.UserSpec{{ID: 1, UUID: "279d4f89-3a2c-488d-a67c-2d39a72acdde"}}

	_, err := buildShadowsocks(M{}, nc, users)
	if err == nil {
		t.Fatal("buildShadowsocks(chacha 2022, 1 user) should error")
	}
	if !strings.Contains(err.Error(), "2022-blake3-chacha20-poly1305") || !strings.Contains(err.Error(), "multi-user") {
		t.Fatalf("error should name the method and the multi-user restriction, got: %v", err)
	}

	// Zero users is single-user (server-key-only) mode, which xray
	// does support for this method.
	if _, err := buildShadowsocks(M{}, nc, nil); err != nil {
		t.Fatalf("buildShadowsocks(chacha 2022, no users) error = %v", err)
	}

	// The error must propagate through buildConfig.
	spec := testNodeSpec(&panel.NodeConfig{Protocol: "shadowsocks", ServerPort: 8388, Cipher: "2022-blake3-chacha20-poly1305", ServerKey: "server-key"})
	if _, err := buildConfig(testKernelCfg, spec, users, kernel.TLSCert{}); err == nil {
		t.Fatal("buildConfig should propagate the chacha multi-user error")
	}
}

func seedUserCounter(t *testing.T, mgr xraystats.Manager, userID int, direction string, val int64) {
	t.Helper()
	name := counterName(userID, direction)
	c := mgr.GetCounter(name)
	if c == nil {
		var err error
		c, err = mgr.RegisterCounter(name)
		if err != nil {
			t.Fatalf("RegisterCounter(%q) error = %v", name, err)
		}
	}
	c.Add(val)
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for free port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// Regression test for two ledger/traffic bugs, exercised against a
// real running instance:
//   - RemoveUsers used to write the intended ledger unconditionally,
//     so a failed removal was forgotten and the user stayed in the
//     validator forever while dropping out of stats and limits.
//   - A removed user's unharvested traffic used to be stranded; it
//     must now be reported exactly once after removal.
func TestXrayRemoveUsersFailedRemovalStaysInLedger(t *testing.T) {
	port := freeTCPPort(t)
	spec := testNodeSpec(&panel.NodeConfig{Protocol: "vmess", ServerPort: port})
	// Three users: removing two of them leaves one in the kernel, so
	// RemoveUsers takes the UserManager path (removing ALL users
	// would take the stop-the-kernel path instead).
	users := []model.UserSpec{
		{ID: 1, UUID: "11111111-1111-1111-1111-111111111111"},
		{ID: 2, UUID: "22222222-2222-2222-2222-222222222222"},
		{ID: 3, UUID: "33333333-3333-3333-3333-333333333333"},
	}

	x := New(testKernelCfg)
	if err := x.Start(spec, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer x.Stop()

	mgr := statsManagerOf(x.instance)
	if mgr == nil {
		t.Fatal("expected a stats manager on the running instance")
	}
	seedUserCounter(t, mgr, 1, "uplink", 100)
	seedUserCounter(t, mgr, 1, "downlink", 200)
	seedUserCounter(t, mgr, 2, "uplink", 500)
	seedUserCounter(t, mgr, 2, "downlink", 700)

	// Create kernel/ledger divergence: remove user 2 from the kernel
	// only, so the ledger-driven RemoveUsers below sees its
	// RemoveUser fail with "not found".
	x.mu.Lock()
	um, err := x.getUserManager()
	x.mu.Unlock()
	if err != nil {
		t.Fatalf("getUserManager() error = %v", err)
	}
	if err := um.RemoveUser(context.Background(), userEmail(2)); err != nil {
		t.Fatalf("pre-remove user 2 from kernel: %v", err)
	}

	removed, err := x.RemoveUsers(users[:2])
	if err != nil {
		t.Fatalf("RemoveUsers() error = %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1 (only user 1 actually removed)", removed)
	}
	ledgerIDs := map[int]bool{}
	for _, u := range x.users {
		ledgerIDs[u.ID] = true
	}
	if ledgerIDs[1] {
		t.Fatal("user 1 must be gone from the ledger after successful removal")
	}
	if !ledgerIDs[2] {
		t.Fatal("user 2 must STAY in the ledger: its removal failed, so the kernel still holds it and a later sync must retry")
	}
	if !ledgerIDs[3] {
		t.Fatal("user 3 was never targeted and must stay in the ledger")
	}

	// First poll: user 1's traffic is the departed final report;
	// user 2 is reported via the normal ledger path.
	traffic, _, _, err := x.GetUserTraffic(context.Background())
	if err != nil {
		t.Fatalf("GetUserTraffic() error = %v", err)
	}
	if got := traffic[1]; got != [2]int64{100, 200} {
		t.Fatalf("traffic[1] = %v, want [100 200] (departed user's final totals)", got)
	}
	if got := traffic[2]; got != [2]int64{500, 700} {
		t.Fatalf("traffic[2] = %v, want [500 700]", got)
	}

	// Second poll: user 1 must NOT be reported again (exactly once),
	// user 2's cumulative totals remain.
	traffic, _, _, err = x.GetUserTraffic(context.Background())
	if err != nil {
		t.Fatalf("second GetUserTraffic() error = %v", err)
	}
	if _, ok := traffic[1]; ok {
		t.Fatalf("traffic[1] = %v on second poll, want absent (departed totals are reported exactly once)", traffic[1])
	}
	if got := traffic[2]; got != [2]int64{500, 700} {
		t.Fatalf("traffic[2] on second poll = %v, want [500 700]", got)
	}
}

// Reload must not install the new user list's limits on the live
// instance before the new config has been built and started: when
// Start fails, the old instance keeps serving and must keep its own
// limits. The same-hash path still refreshes limits in place.
func TestXrayReloadLimitsOrdering(t *testing.T) {
	oldNC := &model.NodeSpec{Protocol: "vmess", ServerPort: 443}
	oldUsers := []model.UserSpec{{ID: 1, UUID: "11111111-1111-1111-1111-111111111111", DeviceLimit: 1}}

	x := New(testKernelCfg)
	x.instance = new(xrayCore.Instance)
	ld := newTestDispatcher()
	x.limitDispatcher = ld
	x.users = oldUsers
	x.lastKernelHash = kernel.ComputeHash(oldNC, oldUsers)
	x.updateDispatcherLimits(oldUsers)

	// Changed config whose build fails (hysteria v1): Reload returns
	// the error and the live limits stay exactly as they were.
	badNC := &model.NodeSpec{Protocol: "hysteria", ServerPort: 443, Version: 1}
	newUsers := []model.UserSpec{
		{ID: 1, UUID: oldUsers[0].UUID, DeviceLimit: 9},
		{ID: 2, UUID: "22222222-2222-2222-2222-222222222222", DeviceLimit: 9},
	}
	if err := x.Reload(badNC, newUsers, kernel.TLSCert{}); err == nil {
		t.Fatal("Reload(hysteria v1) should error")
	}
	if got := ld.deviceLimits[userEmail(1)]; got != 1 {
		t.Fatalf("device limit after failed Reload = %d, want 1 (old limits preserved)", got)
	}
	if _, ok := ld.deviceLimits[userEmail(2)]; ok {
		t.Fatal("failed Reload must not install the new list's limits on the live instance")
	}

	// Same config + same identities, different limits: the same-hash
	// branch applies the refresh.
	bumped := []model.UserSpec{{ID: 1, UUID: oldUsers[0].UUID, DeviceLimit: 5}}
	if err := x.Reload(oldNC, bumped, kernel.TLSCert{}); err != nil {
		t.Fatalf("Reload(same config) error = %v", err)
	}
	if got := ld.deviceLimits[userEmail(1)]; got != 5 {
		t.Fatalf("device limit after same-hash Reload = %d, want 5", got)
	}
}

// An xhttp "extra" delivered as a JSON-encoded string (some panels do
// this) must be parsed into the settings map, not silently dropped.
func TestApplyStreamSettings_XHTTP_ExtraJSONString(t *testing.T) {
	base := M{}
	nc := &model.NodeSpec{
		Protocol: "vless",
		Network:  "xhttp",
		NetworkSettings: map[string]interface{}{
			"path":  "/xh",
			"extra": `{"foo": 1}`,
		},
	}
	applyStreamSettings(base, nc, kernel.TLSCert{})
	xh := base["streamSettings"].(M)["xhttpSettings"].(M)
	extra, ok := xh["extra"].(map[string]interface{})
	if !ok || extra["foo"] != float64(1) {
		t.Fatalf("extra = %v, want parsed map with foo=1", xh["extra"])
	}

	// A string that is not a JSON object is dropped, not passed through.
	base2 := M{}
	nc2 := &model.NodeSpec{
		Protocol:        "vless",
		Network:         "xhttp",
		NetworkSettings: map[string]interface{}{"extra": "not-json"},
	}
	applyStreamSettings(base2, nc2, kernel.TLSCert{})
	xh2 := base2["streamSettings"].(M)["xhttpSettings"].(M)
	if _, ok := xh2["extra"]; ok {
		t.Fatalf("extra = %v, want absent for a non-JSON string", xh2["extra"])
	}
}
