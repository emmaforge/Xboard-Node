package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	xrayCore "github.com/xtls/xray-core/core"
	featurebandwidth "github.com/xtls/xray-core/features/bandwidth"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf/serial"
	xrayProxy "github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	ss2022 "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vmess"
	"golang.org/x/time/rate"

	_ "github.com/xtls/xray-core/main/distro/all"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/geodata"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

const (
	// drainTimeout is how long Stop waits for in-flight connections to finish
	// before hard-killing the instance. Skipped during hot-reload for speed.
	drainTimeout = 5 * time.Second
	// recycleDrainTimeout bounds the background drain of a superseded
	// instance (see closeOld). It used to be 5 minutes, during which the
	// old instance kept accepting connections.
	recycleDrainTimeout = 30 * time.Second
	// startTimeout caps how long instance.Start() may block.
	startTimeout = 30 * time.Second
)

// Xray implements kernel.Kernel by embedding xray-core as a Go library.
//
// Lifecycle:  Start  →  running  →  Stop / Reload
//
// Lock discipline:
//   - mu is held only for brief field swaps (microseconds).
//   - instance.Start() and instance.Close() run OUTSIDE the lock.
//   - running (atomic) gates fast-path checks in IsRunning / GetConnections.
type Xray struct {
	cfg config.KernelConfig

	// mu protects instance, limitDispatcher, users, protocol, inboundTag,
	// lastKernelHash, and cumTraffic. Never held during slow I/O.
	mu              sync.Mutex
	instance        *xrayCore.Instance
	limitDispatcher *LimitDispatcher
	users           []model.UserSpec
	// uuidEmails maps a user UUID to its session email ("user@<id>"). It is
	// append-only on purpose: CloseUserConnections must still resolve a
	// removed user's email after RemoveUsers/UpdateUsers dropped them from
	// users, otherwise their live connections could never be found.
	uuidEmails     map[string]string
	nodeConfig     *model.NodeSpec
	tls            kernel.TLSCert
	protocol       string
	inboundTag     string
	lastKernelHash string
	cumTraffic     map[int][2]int64
	// departedTraffic holds the IDs of users removed since the last
	// GetUserTraffic poll. Their final counter deltas are folded into
	// cumTraffic at removal time (the counters are unreachable once the
	// ledger drops them); aggregateStats reports their totals exactly
	// once and clears the mark, so a removed user's last slice of
	// traffic is billed instead of stranded in cumTraffic forever.
	departedTraffic map[int]bool
	speedLimitFunc  func(string) *rate.Limiter
	// deviceLimitRejectedFunc is called once per device-limit rejection.
	// Stored so it survives instance restarts (which create a fresh
	// LimitDispatcher) and applied in updateDispatcherLimits.
	deviceLimitRejectedFunc func()

	// running is set after a successful Start and cleared before shutdown.
	// Atomic so IsRunning / GetConnections never block.
	running atomic.Bool
}

func New(cfg config.KernelConfig) *Xray {
	return &Xray{
		cfg:        cfg,
		cumTraffic: make(map[int][2]int64),
	}
}

func (x *Xray) Name() string { return "xray" }

func (x *Xray) Capabilities() kernel.Capabilities {
	return kernel.Capabilities{
		PerUserSpeedLimit:    true,
		DeviceLimit:          true,
		BuiltInTrafficStats:  true,
		AliveIPTracking:      true,
		ForceCloseConnection: false,
		// ForceCloseUser is true now: CloseUserConnections closes the
		// dispatcher's tracked writers for the user (see dispatcher.go).
		// Per-connection close by ID is still unsupported, hence
		// ForceCloseConnection stays false.
		ForceCloseUser: true,
	}
}

func (x *Xray) Protocols() []string {
	return []string{
		"vmess", "vless", "trojan", "shadowsocks",
		"hysteria", "socks", "http",
	}
}

// ─── Lifecycle ──────────────────────────────────────────────────────────────

// Start builds a new xray-core instance and atomically replaces the old
// one. The method is organised in five non-overlapping phases so that the
// kernel mutex is never held during slow operations (Start / Close).
// Crucially, the old instance stays alive until the new one is confirmed
// running — if StartNew fails, the old instance is untouched.
//
//	Phase 1 – Build:      generate protobuf config  (no lock, pure computation)
//	Phase 2 – Create:     xrayCore.New + capture LD (brief global lock)
//	Phase 3 – StartNew:   instance.Start            (no lock, potentially slow)
//	Phase 4 – Swap:       store new, extract old     (brief kernel lock)
//	Phase 5 – RecycleOld: close old in background    (non-blocking)
func (x *Xray) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	// ── Phase 1: Build config (no shared state) ─────────────────────────
	x.ensureGeoData(nodeConfig)

	data, err := marshalConfig(x.cfg, nodeConfig, users, tls)
	if err != nil {
		return err
	}

	pbConfig, err := serial.LoadJSONConfig(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("parse xray config: %w", err)
	}

	// ── Phase 2: Create instance (global lock for LD capture) ───────────
	xrayCreationMu.Lock()
	inst, err := xrayCore.New(pbConfig)
	ld := globalLimitDispatcher.Load()
	xrayCreationMu.Unlock()
	if err != nil {
		return fmt.Errorf("create xray: %w", err)
	}

	// ── Phase 3: Start new (no lock, potentially slow) ──────────────────
	if err := startWithTimeout(inst, startTimeout); err != nil {
		inst.Close()
		return err
	}

	// ── Phase 4: Swap old → new (brief kernel lock) ─────────────────────
	x.mu.Lock()
	old := x.instance
	oldLD := x.limitDispatcher
	oldTag := x.inboundTag
	oldUsers := x.users
	// Harvest the old instance's unreported stats deltas into cumTraffic
	// BEFORE swapping: the old instance's counters are per-instance, so
	// resetting cumTraffic here (the old behaviour) silently dropped all
	// traffic accumulated since the last poll. The fold reads the
	// still-current (old) instance and users, so it must run before the
	// swap below. Deltas the old instance accumulates while it drains
	// in Phase 5 are folded by a second harvest just before it is
	// closed (see closeOld); the two folds partition the counters via
	// Set(0), so nothing is counted twice.
	if old != nil {
		x.foldUserStats(statsManagerOf(old), oldUsers)
	}
	x.instance = inst
	x.limitDispatcher = ld
	x.users = users
	x.nodeConfig = nodeConfig
	x.tls = tls
	x.protocol = nodeConfig.Protocol
	x.inboundTag = nodeConfig.Protocol + "-in"
	// cumTraffic is intentionally NOT reset: it now holds the harvested
	// old-instance totals, and the new instance's counters start at zero.
	x.lastKernelHash = kernel.ComputeHash(nodeConfig, users)
	x.running.Store(true)
	x.mu.Unlock()

	// ── Phase 5: Recycle old (background, non-blocking) ─────────────────
	closeOld(old, oldLD, oldTag, func() {
		// Final harvest of the old instance, after its drain: traffic
		// its surviving connections generated since the Phase-4 fold
		// would otherwise die with the instance.
		x.mu.Lock()
		x.foldUserStats(statsManagerOf(old), oldUsers)
		x.mu.Unlock()
	})

	x.rememberUserEmails(users)
	x.updateDispatcherLimits(users)
	x.updateBandwidthLimits(users)

	nlog.Core().Info("xray started",
		"users", len(users),
		"protocol", nodeConfig.Protocol,
	)
	return nil
}

// Reload updates dispatcher limits and handles configuration changes.
// Since Xray does not support granular inbound reconstruction without an
// instance restart for most transport/TLS settings, it triggers a full restart
// if any kernel-affecting fields (hash mismatch) have changed.
func (x *Xray) Reload(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	newHash := kernel.ComputeHash(nodeConfig, users)

	x.mu.Lock()
	same := x.lastKernelHash == newHash && tlsEqual(x.tls, tls)
	if same {
		x.users = users
		x.mu.Unlock()
		// Config unchanged: refreshing limits on the live instance is
		// the whole update, so it is safe to apply them here.
		x.rememberUserEmails(users)
		x.updateDispatcherLimits(users)
		x.updateBandwidthLimits(users)
		nlog.Core().Debug("xray: limits updated, kernel configuration unchanged")
		return nil
	}
	x.mu.Unlock()

	// Config changed: do NOT touch the live instance's limits yet.
	// Start applies the new limits only after the new instance is
	// running; if Start fails, the old instance keeps serving with
	// its own (matching) limits instead of the new list's.
	nlog.Core().Info("xray: configuration changed, performing full restart")
	return x.Start(nodeConfig, users, tls)
}

// Stop gracefully shuts down the kernel: close the listener first, then
// drain in-flight connections, then hard-close on timeout. The old order
// (drain, then close in the background) left the listener accepting
// while draining, and with SO_REUSEPORT the kernel load-balanced new
// connections between the old and new instances during a reload.
func (x *Xray) Stop() {
	x.running.Store(false)

	x.mu.Lock()
	inst := x.instance
	ld := x.limitDispatcher
	tag := x.inboundTag
	x.instance = nil
	x.limitDispatcher = nil
	// Clearing the user ledger and kernel hash here keeps RemoveUsers'
	// empty-set path (which stops the kernel) consistent: a later Reload
	// must not mistake the stopped kernel for an unchanged configuration.
	x.users = nil
	x.lastKernelHash = ""
	x.mu.Unlock()

	if inst == nil {
		return
	}
	// Step 1: close the listener so no new connections arrive.
	removeInboundListener(inst, tag)
	// Step 2: drain in-flight connections (best-effort, bounded).
	if ld != nil {
		drainConns(ld, drainTimeout)
	}
	// Step 3: hard-close everything still open, even on drain timeout.
	inst.Close()
	if ld != nil {
		ld.ResetConns()
	}
}

func (x *Xray) IsRunning() bool { return x.running.Load() }

func tlsEqual(a, b kernel.TLSCert) bool {
	return bytes.Equal(a.CertPEM, b.CertPEM) && bytes.Equal(a.KeyPEM, b.KeyPEM)
}

// ─── Observability ──────────────────────────────────────────────────────────

// GetUserTraffic returns per-user cumulative traffic from xray's built-in
// stats pipeline and connection state from the admission dispatcher when
// available. The dispatcher intentionally no longer wraps transport links,
// so traffic accounting must come from xray-core itself.
func (x *Xray) GetUserTraffic(_ context.Context) (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int, err error) {
	if !x.running.Load() {
		return nil, nil, 0, nil
	}

	x.mu.Lock()
	ld := x.limitDispatcher
	traffic, err = x.aggregateStats()
	x.mu.Unlock()
	if err != nil {
		return nil, nil, 0, err
	}

	if ld != nil {
		aliveIPs, connCount = ld.GetConnectionState()
	}
	return traffic, aliveIPs, connCount, nil
}

func (x *Xray) CloseConnection(_ context.Context, _ string) error {
	// No-op: xray doesn't support force-closing individual connections.
	// User removal goes through RemoveUsers which removes the inbound user.
	return nil
}

// rememberUserEmails records UUID→session-email mappings. It never deletes
// entries, so a removed user can still be resolved when their live
// connections are force-closed after removal.
func (x *Xray) rememberUserEmails(users []model.UserSpec) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.uuidEmails == nil {
		x.uuidEmails = make(map[string]string)
	}
	for _, u := range users {
		if u.UUID != "" {
			x.uuidEmails[u.UUID] = userEmail(u.ID)
		}
	}
}

func (x *Xray) CloseUserConnections(_ context.Context, uuid string) error {
	if uuid == "" {
		return nil
	}
	x.mu.Lock()
	ld := x.limitDispatcher
	email := x.uuidEmails[uuid]
	x.mu.Unlock()
	if ld == nil {
		return nil
	}
	// Session emails are normally "user@<id>"; close by that email, and
	// also by the UUID itself in case a protocol used it as the email.
	if email != "" {
		ld.CloseUserConnections(email)
	}
	ld.CloseUserConnections(uuid)
	return nil
}

// SetSpeedLimitFunc wires xray's patched bandwidth feature to the shared
// per-user limiter callback used by the service layer. Unlike the old no-op
// behavior, xray now consumes this callback to support dynamic speed updates.
func (x *Xray) SetSpeedLimitFunc(fn func(string) *rate.Limiter) {
	x.mu.Lock()
	x.speedLimitFunc = fn
	x.mu.Unlock()
	x.updateBandwidthLimits(nil)
}

// SetDeviceLimitFunc is a no-op for xray — device limits are already
// gate-kept by LimitDispatcher.checkDeviceLimit at Dispatch time.
func (x *Xray) SetDeviceLimitFunc(_ func(string) (int, bool)) {}

// SetDeviceLimitRejectedFunc configures the callback invoked once per
// connection rejected by the dispatcher's device-limit gate. It is stored
// so instance restarts keep it, forwarded to the current dispatcher when
// one exists, and re-applied in updateDispatcherLimits for dispatchers
// created by later Starts.
func (x *Xray) SetDeviceLimitRejectedFunc(fn func()) {
	x.mu.Lock()
	x.deviceLimitRejectedFunc = fn
	ld := x.limitDispatcher
	x.mu.Unlock()
	if ld != nil {
		ld.SetDeviceLimitRejectedFunc(fn)
	}
}

// UpdateGlobalDevices forwards panel-aggregated cross-node device state to
// the LimitDispatcher, translating panel user IDs to session emails.
// Previously this was a no-op, so xray nodes enforced device limits using
// only local connections and cross-node limits silently did not apply.
func (x *Xray) UpdateGlobalDevices(users map[int][]string) {
	x.mu.Lock()
	ld := x.limitDispatcher
	x.mu.Unlock()
	if ld == nil {
		return
	}
	byEmail := make(map[string]map[string]bool, len(users))
	for uid, ips := range users {
		set := make(map[string]bool, len(ips))
		for _, ip := range ips {
			set[ip] = true
		}
		byEmail[userEmail(uid)] = set
	}
	ld.UpdateGlobalDevices(byEmail)
}

// ClearGlobalDevices resets cross-node device state (on WS disconnect).
func (x *Xray) ClearGlobalDevices() {
	x.mu.Lock()
	ld := x.limitDispatcher
	x.mu.Unlock()
	if ld == nil {
		return
	}
	ld.ClearGlobalDevices()
}

// ─── User management (non-disruptive where possible) ────────────────────────

// AddUsers adds new users to the running kernel via xray's UserManager API.
// For protocols that support UserManager (vmess, vless, trojan, shadowsocks),
// this is truly hitless — no restart, no connection disruption.
// For unsupported protocols (socks, http), falls back to full restart.
//
// Delta "add" events also carry property updates (speed/device limits) for
// existing users, so this method always merges properties and refreshes the
// dispatcher limits — even when no brand-new users need to be added.
func (x *Xray) AddUsers(users []model.UserSpec) (int, error) {
	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, fmt.Errorf("not running")
	}

	// Merge: overwrite existing users' properties, collect truly new ones.
	userMap := make(map[int]model.UserSpec, len(x.users))
	for _, u := range x.users {
		userMap[u.ID] = u
	}
	var toAdd []model.UserSpec
	for _, u := range users {
		if _, exists := userMap[u.ID]; !exists {
			toAdd = append(toAdd, u)
		}
		userMap[u.ID] = u // always overwrite properties
	}
	merged := make([]model.UserSpec, 0, len(userMap))
	for _, u := range userMap {
		merged = append(merged, u)
	}

	if len(toAdd) == 0 {
		// No new kernel users, but properties (limits) may have changed.
		x.users = merged
		x.mu.Unlock()
		x.rememberUserEmails(merged)
		x.updateDispatcherLimits(merged)
		x.updateBandwidthLimits(merged)
		return 0, nil
	}

	um, err := x.getUserManager()
	if err != nil {
		// Protocol doesn't support UserManager → full restart
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: AddUsers fallback to restart", "reason", err)
		if err := x.Start(nc, merged, t); err != nil {
			return 0, err
		}
		return len(toAdd), nil
	}

	proto := x.protocol
	nc := x.nodeConfig
	x.mu.Unlock()

	ctx := context.Background()
	added := 0
	failed := make(map[int]bool)
	for _, u := range toAdd {
		mu, err := toMemoryUser(proto, nc, u)
		if err != nil {
			nlog.Core().Warn("xray: skip user, cannot build account", "user", u.ID, "error", err)
			failed[u.ID] = true
			continue
		}
		if err := um.AddUser(ctx, mu); err != nil {
			nlog.Core().Warn("xray: AddUser failed", "user", u.ID, "error", err)
			failed[u.ID] = true
			continue
		}
		added++
	}

	// Bookkeeping must reflect the kernel, not the intent: a user whose
	// AddUser failed is NOT in the kernel, so it must not enter the
	// x.users ledger. Otherwise the next full sync's UserDiff would see
	// the user as already present and never retry the add.
	ledger := ledgerAfterUserOps(merged, nil, failed, nil)
	x.mu.Lock()
	x.users = ledger
	x.mu.Unlock()
	x.rememberUserEmails(ledger)
	x.updateDispatcherLimits(ledger)
	x.updateBandwidthLimits(ledger)

	nlog.Core().Info("xray: users added via UserManager", "added", added, "total", len(ledger))
	return added, nil
}

// RemoveUsers removes users from the running kernel via xray's UserManager API.
// Truly hitless for supported protocols — remaining connections unaffected.
func (x *Xray) RemoveUsers(users []model.UserSpec) (int, error) {
	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, fmt.Errorf("not running")
	}
	removeSet := make(map[int]struct{}, len(users))
	for _, u := range users {
		removeSet[u.ID] = struct{}{}
	}
	prevUsers := x.users
	var kept, toRemove []model.UserSpec
	for _, u := range prevUsers {
		if _, rm := removeSet[u.ID]; rm {
			toRemove = append(toRemove, u)
		} else {
			kept = append(kept, u)
		}
	}
	removed := len(toRemove)
	if removed == 0 {
		x.mu.Unlock()
		return 0, nil
	}

	if len(kept) == 0 {
		// Last users going away: fold their final stats and mark them
		// departed BEFORE Stop discards the instance, or their traffic
		// since the last poll is lost with it.
		x.foldUserStats(statsManagerOf(x.instance), prevUsers)
		for _, u := range toRemove {
			x.markDepartedLocked(u.ID)
		}
		x.mu.Unlock()
		x.Stop()
		return removed, nil
	}

	um, err := x.getUserManager()
	if err != nil {
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: RemoveUsers fallback to restart", "reason", err)
		if err := x.Start(nc, kept, t); err != nil {
			return 0, err
		}
		// Start's swap harvest folded the old instance's counters for
		// the old ledger (which included the removed users); mark them
		// so their final totals are reported once.
		x.mu.Lock()
		for _, u := range toRemove {
			x.markDepartedLocked(u.ID)
		}
		x.mu.Unlock()
		return removed, nil
	}

	// Harvest the removed users' stats BEFORE the removals land: once
	// they leave the ledger, aggregateStats no longer reads their
	// counters and whatever they accumulated since the last poll would
	// be stranded in the instance.
	x.foldUserStats(statsManagerOf(x.instance), prevUsers)
	x.mu.Unlock()

	ctx := context.Background()
	actualRemoved := 0
	failedRemove := make(map[int]bool)
	for _, u := range users {
		email := userEmail(u.ID)
		if err := um.RemoveUser(ctx, email); err != nil {
			nlog.Core().Debug("xray: RemoveUser skipped", "user", u.ID, "error", err)
			failedRemove[u.ID] = true
			continue
		}
		actualRemoved++
	}

	// The ledger must reflect the kernel, not the intent (same rule as
	// UpdateUsers): a user whose RemoveUser failed is still in the
	// validator, so they stay in the ledger — otherwise every later
	// sync diffs ledger-vs-target, sees nothing to do, and the stale
	// validator entry becomes permanent while the user also drops out
	// of traffic stats and limit enforcement.
	ledger := ledgerAfterUserOps(kept, toRemove, nil, failedRemove)
	ledgerIDs := make(map[int]bool, len(ledger))
	for _, u := range ledger {
		ledgerIDs[u.ID] = true
	}

	x.mu.Lock()
	x.users = ledger
	for _, u := range toRemove {
		if !failedRemove[u.ID] && !ledgerIDs[u.ID] {
			x.markDepartedLocked(u.ID)
		}
	}
	x.mu.Unlock()
	x.updateDispatcherLimits(ledger)
	x.updateBandwidthLimits(ledger)

	nlog.Core().Info("xray: users removed via UserManager", "removed", actualRemoved, "total", len(ledger))
	return actualRemoved, nil
}

// UpdateUsers replaces the entire user set. If only speed/device limits
// changed, updates the dispatcher without restarting. Otherwise uses
// UserManager for hitless add/remove where supported.
func (x *Xray) UpdateUsers(users []model.UserSpec) (added, removed int, err error) {
	x.mu.Lock()
	if x.instance == nil {
		x.mu.Unlock()
		return 0, 0, fmt.Errorf("not running")
	}
	toAdd, toRemove := kernel.UserDiff(x.users, users)
	added, removed = len(toAdd), len(toRemove)

	if added == 0 && removed == 0 {
		// Only limits changed — update dispatcher without restart.
		x.users = users
		x.mu.Unlock()
		x.rememberUserEmails(users)
		x.updateDispatcherLimits(users)
		x.updateBandwidthLimits(users)
		nlog.Core().Info("xray: limits updated, kernel unchanged")
		return 0, 0, nil
	}

	um, umErr := x.getUserManager()
	if umErr != nil {
		// Protocol doesn't support UserManager → full restart
		nc, t := x.nodeConfig, x.tls
		x.mu.Unlock()
		nlog.Core().Debug("xray: UpdateUsers fallback to restart", "reason", umErr)
		if err = x.Start(nc, users, t); err != nil {
			return 0, 0, err
		}
		// Start's swap harvest folded the old instance's counters for
		// the old ledger; mark users who left the set entirely (not
		// UUID rotations, whose ID stays) so their final totals are
		// reported once.
		newIDs := make(map[int]bool, len(users))
		for _, u := range users {
			newIDs[u.ID] = true
		}
		x.mu.Lock()
		for _, u := range toRemove {
			if !newIDs[u.ID] {
				x.markDepartedLocked(u.ID)
			}
		}
		x.mu.Unlock()
		return
	}

	// Harvest stats BEFORE the removals below land: once a user leaves
	// the ledger, aggregateStats no longer reads their counters and
	// whatever they accumulated since the last poll would be stranded
	// in the instance.
	x.foldUserStats(statsManagerOf(x.instance), x.users)

	proto := x.protocol
	nc := x.nodeConfig
	x.mu.Unlock()

	ctx := context.Background()

	// Remove first, then add (order matters for UUID changes on same ID).
	// Like AddUsers, the ledger must reflect the kernel: failed adds
	// stay out (so a later full sync retries them) and failed removes
	// stay in (the user is still in the kernel). Returned counts are
	// the operations that actually succeeded, not just the diff.
	failedAdd := make(map[int]bool)
	failedRemove := make(map[int]bool)
	actualAdded, actualRemoved := 0, 0
	for _, u := range toRemove {
		email := userEmail(u.ID)
		if err := um.RemoveUser(ctx, email); err != nil {
			nlog.Core().Debug("xray: RemoveUser skipped in UpdateUsers", "user", u.ID, "error", err)
			failedRemove[u.ID] = true
			continue
		}
		actualRemoved++
	}
	for _, u := range toAdd {
		mu, err := toMemoryUser(proto, nc, u)
		if err != nil {
			nlog.Core().Warn("xray: skip user in UpdateUsers", "user", u.ID, "error", err)
			failedAdd[u.ID] = true
			continue
		}
		if err := um.AddUser(ctx, mu); err != nil {
			nlog.Core().Warn("xray: AddUser failed in UpdateUsers", "user", u.ID, "error", err)
			failedAdd[u.ID] = true
			continue
		}
		actualAdded++
	}
	ledger := ledgerAfterUserOps(users, toRemove, failedAdd, failedRemove)
	ledgerIDs := make(map[int]bool, len(ledger))
	for _, u := range ledger {
		ledgerIDs[u.ID] = true
	}

	x.mu.Lock()
	x.users = ledger
	// Users who actually left (successful remove, ID not carried over
	// by a UUID rotation) get one final traffic report.
	for _, u := range toRemove {
		if !failedRemove[u.ID] && !ledgerIDs[u.ID] {
			x.markDepartedLocked(u.ID)
		}
	}
	x.mu.Unlock()
	x.rememberUserEmails(ledger)
	x.updateDispatcherLimits(ledger)
	x.updateBandwidthLimits(ledger)

	nlog.Core().Info("xray: users updated via UserManager", "added", actualAdded, "removed", actualRemoved, "total", len(ledger))
	return actualAdded, actualRemoved, nil
}

var _ kernel.Kernel = (*Xray)(nil)

// ─── Internal helpers ───────────────────────────────────────────────────────

// ledgerAfterUserOps builds the user ledger that matches kernel state
// after an add/remove batch: failed adds are excluded (so a later full
// sync's UserDiff retries them) and failed removes are retained (the
// user is still in the kernel). `users` is the intended post-op set;
// `toRemove` lists users the batch tried to remove.
func ledgerAfterUserOps(users, toRemove []model.UserSpec, failedAdd, failedRemove map[int]bool) []model.UserSpec {
	ledger := make([]model.UserSpec, 0, len(users))
	for _, u := range users {
		if !failedAdd[u.ID] {
			ledger = append(ledger, u)
		}
	}
	for _, u := range toRemove {
		if failedRemove[u.ID] {
			ledger = append(ledger, u)
		}
	}
	return ledger
}

// getUserManager extracts the UserManager from the running xray instance's
// inbound handler. Must be called with x.mu held.
// Returns error for protocols that don't support UserManager (socks, http).
func (x *Xray) getUserManager() (xrayProxy.UserManager, error) {
	if x.instance == nil {
		return nil, fmt.Errorf("instance is nil")
	}

	im := x.instance.GetFeature(inbound.ManagerType())
	if im == nil {
		return nil, fmt.Errorf("inbound manager not available")
	}
	inboundMgr, ok := im.(inbound.Manager)
	if !ok {
		return nil, fmt.Errorf("inbound manager type assertion failed")
	}

	handler, err := inboundMgr.GetHandler(context.Background(), x.inboundTag)
	if err != nil {
		return nil, fmt.Errorf("get handler %q: %w", x.inboundTag, err)
	}

	gi, ok := handler.(xrayProxy.GetInbound)
	if !ok {
		return nil, fmt.Errorf("handler does not implement GetInbound")
	}

	um, ok := gi.GetInbound().(xrayProxy.UserManager)
	if !ok {
		return nil, fmt.Errorf("protocol %q does not support UserManager", x.protocol)
	}

	return um, nil
}

// toMemoryUser converts a model.UserSpec into an xray protocol.MemoryUser for the
// given protocol. Each protocol needs a different Account type.
func toMemoryUser(proto string, nc *model.NodeSpec, u model.UserSpec) (*protocol.MemoryUser, error) {
	email := userEmail(u.ID)
	mu := &protocol.MemoryUser{Email: email, Level: 0}

	switch proto {
	case "vmess":
		id, err := uuid.ParseString(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("parse vmess UUID: %w", err)
		}
		mu.Account = &vmess.MemoryAccount{
			ID:       protocol.NewID(id),
			Security: protocol.SecurityType_AUTO,
		}

	case "vless":
		id, err := uuid.ParseString(u.UUID)
		if err != nil {
			return nil, fmt.Errorf("parse vless UUID: %w", err)
		}
		account := &vless.MemoryAccount{
			ID:         protocol.NewID(id),
			Encryption: "none",
		}
		if nc.Flow != "" {
			account.Flow = nc.Flow
		}
		mu.Account = account

	case "trojan":
		mu.Account = &trojan.MemoryAccount{
			Password: u.UUID,
			Key:      trojanHexSha224(u.UUID),
		}

	case "shadowsocks":
		if ss2022Cfg, isSS2022 := ss2022Methods[nc.Cipher]; isSS2022 {
			// 2022 multi-user mode: the key must be the exact string
			// the config path derives (see ss2022UserKey) — xray-core
			// feeds MemoryAccount.Key verbatim into its password
			// table, so the raw UUID here would register a different
			// PSK than the config-built client and never authenticate.
			mu.Account = &ss2022.MemoryAccount{Key: ss2022UserKey(u.UUID, ss2022Cfg.size)}
		} else {
			// Traditional SS — build via getCipher path. An unknown
			// cipher is an error, not a silent AES-256-GCM default:
			// the old default made clients fail with no server-side
			// clue whenever the panel sent a cipher xray does not
			// know (e.g. a typo or a new method).
			ct, err := parseCipherType(nc.Cipher)
			if err != nil {
				return nil, err
			}
			cipherObj, err := (&shadowsocks.Account{CipherType: ct, Password: u.UUID}).AsAccount()
			if err != nil {
				return nil, fmt.Errorf("build ss account: %w", err)
			}
			mu.Account = cipherObj
		}

	default:
		return nil, fmt.Errorf("protocol %q does not support MemoryUser", proto)
	}

	return mu, nil
}

// parseCipherType maps a cipher name string to the xray CipherType enum.
// Unknown ciphers (including empty) are an error: silently defaulting to
// AES-256-GCM hid panel misconfiguration behind client-side failures.
func parseCipherType(cipher string) (shadowsocks.CipherType, error) {
	switch cipher {
	case "aes-128-gcm":
		return shadowsocks.CipherType_AES_128_GCM, nil
	case "aes-256-gcm":
		return shadowsocks.CipherType_AES_256_GCM, nil
	case "chacha20-ietf-poly1305", "chacha20-poly1305":
		return shadowsocks.CipherType_CHACHA20_POLY1305, nil
	case "xchacha20-ietf-poly1305", "xchacha20-poly1305":
		return shadowsocks.CipherType_XCHACHA20_POLY1305, nil
	case "none", "plain":
		return shadowsocks.CipherType_NONE, nil
	default:
		return shadowsocks.CipherType_UNKNOWN, fmt.Errorf("unsupported shadowsocks cipher %q", cipher)
	}
}

// trojanHexSha224 computes the SHA-224 hex key used by trojan protocol.
func trojanHexSha224(password string) []byte {
	// Replicates the exact logic from xray-core/proxy/trojan/config.go hexSha224
	h := sha256.New224()
	h.Write([]byte(password))
	buf := make([]byte, 56)
	hexEncode(buf, h.Sum(nil))
	return buf
}

// hexEncode is a minimal hex encoder (avoids importing encoding/hex).
func hexEncode(dst, src []byte) {
	const hextable = "0123456789abcdef"
	for i, v := range src {
		dst[i*2] = hextable[v>>4]
		dst[i*2+1] = hextable[v&0x0f]
	}
}

// ensureGeoData downloads geo databases when routes reference geoip/geosite.
func (x *Xray) ensureGeoData(nc *model.NodeSpec) {
	// BlockAds / BlockPTTracker / BlockAntivirus / BlockCompetitor also
	// need geosite.dat (xray reads the categories natively).
	needIP, needSite := kernel.NeedsGeoIP(nc.Routes), kernel.NeedsGeoSite(nc.Routes) || x.cfg.BlockAds || x.cfg.BlockPTTracker || x.cfg.BlockAntivirus || x.cfg.BlockCompetitor
	if !needIP && !needSite {
		return
	}
	dir := x.cfg.GeoDataDir
	if err := geodata.Ensure(dir, needIP, needSite, "xray"); err != nil {
		nlog.Core().Warn("geo database unavailable", "error", err)
	}
	// Weekly ads refresh (v1.0.6): geosite.dat also backs the built-in
	// block rules on xray, so a stale copy is re-downloaded here on every
	// Start when any geosite-backed block rule is on. A failed refresh
	// only warns — the old file stays and the rules keep working.
	if x.cfg.BlockAds || x.cfg.BlockPTTracker || x.cfg.BlockAntivirus || x.cfg.BlockCompetitor {
		if _, err := geodata.RefreshAdsData(dir, "xray", false); err != nil {
			nlog.Core().Warn("ads data refresh failed, keeping old rules", "error", err)
		}
	}
	// Process-global state: only write it when it actually changes,
	// not on every Start.
	if os.Getenv("XRAY_LOCATION_ASSET") != dir {
		os.Setenv("XRAY_LOCATION_ASSET", dir)
	}
}

// marshalConfig builds the xray JSON config and returns the raw bytes.
func marshalConfig(cfg config.KernelConfig, nc *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) ([]byte, error) {
	cfgMap, err := buildConfig(cfg, nc, users, tls)
	if err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(cfgMap, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	nlog.Core().Debug("xray config generated", "len", len(data))
	return data, nil
}

// startWithTimeout runs instance.Start() with a bounded deadline.
func startWithTimeout(inst *xrayCore.Instance, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- inst.Start() }()

	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("start xray: %w", err)
		}
		return nil
	case <-time.After(timeout):
		// Start may still succeed after the deadline. Closing the
		// instance concurrently with its own Start is racy, and
		// dropping the reference would leak a listening instance
		// nobody owns. Keep the handle: once the Start goroutine
		// returns, close the instance if it did come up.
		go func() {
			if err := <-done; err == nil {
				inst.Close()
			}
		}()
		return fmt.Errorf("start xray: timeout after %v", timeout)
	}
}

// removeInboundListener closes only the inbound listener of an instance
// (via the inbound manager's RemoveHandler), leaving already-accepted
// connections running so they can drain. This is what makes "close the
// listener first, then drain" possible without killing live connections.
func removeInboundListener(inst *xrayCore.Instance, tag string) {
	if inst == nil || tag == "" {
		return
	}
	im := inst.GetFeature(inbound.ManagerType())
	if im == nil {
		return
	}
	mgr, ok := im.(inbound.Manager)
	if !ok {
		return
	}
	// Errors (e.g. handler already gone) are best-effort here: the
	// subsequent inst.Close() still guarantees the listener is gone.
	_ = mgr.RemoveHandler(context.Background(), tag)
}

// closeOld shuts down a previously running instance and its dispatcher.
// The listener is closed synchronously in the calling goroutine — before
// Start returns — so no new connection can land on the old instance
// (with SO_REUSEPORT a still-listening old instance would split new
// connections with the new one). Only the drain + hard close run in the
// background, bounded by recycleDrainTimeout; a drain timeout still ends
// in a hard close via inst.Close(). harvest, when non-nil, runs after
// the drain and immediately before the hard close (Start uses it for a
// final stats fold of the old instance).
func closeOld(inst *xrayCore.Instance, ld *LimitDispatcher, tag string, harvest func()) {
	if inst == nil {
		return
	}
	// 1. Close the listener first, synchronously.
	removeInboundListener(inst, tag)
	go func() {
		// 2. Drain in-flight connections (best effort, bounded).
		if ld != nil {
			drainConns(ld, recycleDrainTimeout)
		}
		// 3. Final harvest (e.g. stats) while the instance is still open.
		if harvest != nil {
			harvest()
		}
		// 4. Hard close, even if the drain timed out.
		inst.Close()
		if ld != nil {
			ld.ResetConns()
		}
		nlog.Core().Debug("xray: old instance recycled")
	}()
}

// drainConns waits up to timeout for the dispatcher's active connections to
// reach zero. Used only during graceful Stop, not during hot-reload.
func drainConns(ld *LimitDispatcher, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ld.connCount.Load() == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// statsManagerOf returns the stats.Manager of an xray instance, or nil
// when the instance or the feature is unavailable.
func statsManagerOf(inst *xrayCore.Instance) stats.Manager {
	if inst == nil {
		return nil
	}
	sm := inst.GetFeature(stats.ManagerType())
	if sm == nil {
		return nil
	}
	mgr, ok := sm.(stats.Manager)
	if !ok {
		return nil
	}
	return mgr
}

// foldUserStats reads (and resets) the per-user traffic counters of mgr
// for the given users and folds the deltas into x.cumTraffic. Must be
// called with x.mu held. Counter reads use Set(0), which atomically
// takes the current value, so each delta is folded exactly once even
// when several folds touch the same counter over an instance's life
// (poll harvest, removal harvest, pre-swap and post-drain recycle
// harvests partition the deltas between them — they never overlap).
func (x *Xray) foldUserStats(mgr stats.Manager, users []model.UserSpec) {
	if mgr == nil {
		return
	}
	for _, u := range users {
		email := userEmail(u.ID)

		var dUp, dDown int64
		if c := mgr.GetCounter(fmt.Sprintf("user>>>%s>>>traffic>>>uplink", email)); c != nil {
			dUp = c.Set(0)
		}
		if c := mgr.GetCounter(fmt.Sprintf("user>>>%s>>>traffic>>>downlink", email)); c != nil {
			dDown = c.Set(0)
		}

		if dUp > 0 || dDown > 0 {
			cum := x.cumTraffic[u.ID]
			cum[0] += dUp
			cum[1] += dDown
			x.cumTraffic[u.ID] = cum
		}
	}
}

// markDepartedLocked records a user ID whose final traffic totals must
// be reported once by the next aggregateStats even though the user is
// leaving the ledger. Must be called with x.mu held.
func (x *Xray) markDepartedLocked(userID int) {
	if x.departedTraffic == nil {
		x.departedTraffic = make(map[int]bool)
	}
	x.departedTraffic[userID] = true
}

// aggregateStats reads xray's built-in stats counters and returns
// per-user cumulative traffic. Must be called with x.mu held.
func (x *Xray) aggregateStats() (map[int][2]int64, error) {
	mgr := statsManagerOf(x.instance)
	if mgr == nil {
		return nil, nil
	}
	x.foldUserStats(mgr, x.users)

	traffic := make(map[int][2]int64)
	for _, u := range x.users {
		if cum := x.cumTraffic[u.ID]; cum[0] > 0 || cum[1] > 0 {
			traffic[u.ID] = cum
		}
	}
	// Users removed since the last poll: their final deltas were folded
	// into cumTraffic at removal time. Report their totals exactly once
	// so the tail of their traffic is billed, then clear the mark (the
	// cumTraffic entry itself stays, so a later re-add of the same ID
	// continues from the correct cumulative base).
	for id := range x.departedTraffic {
		if cum := x.cumTraffic[id]; cum[0] > 0 || cum[1] > 0 {
			traffic[id] = cum
		}
		delete(x.departedTraffic, id)
	}
	return traffic, nil
}

// updateBandwidthLimits configures the patched xray-core bandwidth feature
// with per-user speed limits in bytes per second.
func (x *Xray) updateBandwidthLimits(users []model.UserSpec) {
	x.mu.Lock()
	inst := x.instance
	fn := x.speedLimitFunc
	currentUsers := x.users
	x.mu.Unlock()
	if inst == nil {
		return
	}
	feat := inst.GetFeature(featurebandwidth.ManagerType())
	if feat == nil {
		return
	}
	bm, ok := feat.(featurebandwidth.Manager)
	if !ok {
		return
	}
	if users == nil {
		users = currentUsers
	}
	// Cancel must reach existing connections, not just new ones.
	// xray-core's dispatcher wraps each connection's writer in a
	// RateLimitWriter holding the limiter pointer fetched from this
	// manager at dispatch time, so deleting or replacing the manager
	// entry alone leaves live connections throttled on the old bucket.
	// Retire the manager's CURRENT entry in place before Reset() wipes
	// it: this unlimits live connections even when their bucket is not
	// the shared SpeedTracker bucket — e.g. buckets created by the
	// fn == nil fallback below (SetUserLimit), or a bucket the manager
	// still holds after SpeedTracker replaced its own. For the normal
	// shared-bucket case this is a harmless no-op: the service layer
	// already retired the same bucket in place.
	retireCancelledLimiters(bm, users)
	bm.Reset()
	for _, u := range users {
		email := userEmail(u.ID)
		if fn != nil {
			bm.SetUserLimiter(email, fn(u.UUID))
			continue
		}
		bps := int64(u.SpeedLimit) * 1_000_000 / 8
		bm.SetUserLimit(email, bps)
	}
}

// unlimitedBurst mirrors limiter.retireBucket: the burst of a retired
// bucket. The rate itself is rate.Inf, so no token wait is ever imposed.
const unlimitedBurst = 1 << 30

// retireCancelledLimiters retires in place the bandwidth manager's current
// limiter for every user whose new ledger entry carries no speed limit.
// It must run before the manager is Reset: after Reset the old entries
// are unreachable, but live connections still hold pointers to them.
func retireCancelledLimiters(bm featurebandwidth.Manager, users []model.UserSpec) {
	if bm == nil {
		return
	}
	for _, u := range users {
		if u.SpeedLimit > 0 {
			continue
		}
		if lim := bm.GetUserLimiter(userEmail(u.ID)); lim != nil {
			lim.SetLimit(rate.Inf)
			lim.SetBurst(unlimitedBurst)
		}
	}
}

// updateDispatcherLimits configures the LimitDispatcher with per-user
// device-limit admission metadata only. Speed limits are enforced by the
// patched xray-core bandwidth feature.
func (x *Xray) updateDispatcherLimits(users []model.UserSpec) {
	x.mu.Lock()
	ld := x.limitDispatcher
	rejectedFn := x.deviceLimitRejectedFunc
	x.mu.Unlock()
	if ld == nil {
		return
	}
	if rejectedFn != nil {
		ld.SetDeviceLimitRejectedFunc(rejectedFn)
	}

	emailToUID := make(map[string]int, len(users)*2)
	deviceLimits := make(map[string]int)

	for _, u := range users {
		email := userEmail(u.ID)
		emailToUID[email] = u.ID
		emailToUID[u.UUID] = u.ID
		if u.DeviceLimit > 0 {
			deviceLimits[email] = u.DeviceLimit
			deviceLimits[u.UUID] = u.DeviceLimit
		}
	}

	ld.UpdateLimits(emailToUID, deviceLimits, nil)
}

// xrayCreationMu serialises xrayCore.New() + globalLimitDispatcher capture
// so that concurrent Xray instances in multi-node mode each capture their
// own LimitDispatcher.
var xrayCreationMu sync.Mutex
