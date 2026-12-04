package singbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	singLog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
	singJSON "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"golang.org/x/time/rate"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/geodata"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// drainTimeout is how long stop() waits for in-flight connections to finish
// naturally after closing all listen sockets, before hard-killing them.
const drainTimeout = 5 * time.Second

// SingBox implements kernel.Kernel by embedding sing-box as a Go library.
//
// User operations (AddUsers/RemoveUsers/UpdateUsers) use sing-box's native
// UpdatableInbound interface, which hot-swaps user credentials without
// restarting listeners — zero connection disruption.
type SingBox struct {
	cfg config.KernelConfig

	mu     sync.RWMutex
	box    *box.Box
	ctx    context.Context
	cancel context.CancelFunc

	users      []model.UserSpec
	nodeConfig *model.NodeSpec
	tls        kernel.TLSCert

	// connTracker is our lightweight in-process byte/IP tracker.
	// Created fresh on every Start (full restart).
	// Survives Reload (hot-swap) since live connections persist.
	connTracker *ConnTracker

	// speedLimitFunc resolves a user UUID to a *rate.Limiter.
	// Set once by SetSpeedLimitFunc and forwarded to every new ConnTracker.
	speedLimitFunc func(string) *rate.Limiter

	// deviceLimitFunc resolves a user UUID to (limit, hasLimit) for gate-keeping.
	// Set once by SetDeviceLimitFunc and forwarded to every new ConnTracker.
	deviceLimitFunc func(string) (int, bool)

	// deviceLimitRejectedFunc is called once per device-limit rejection.
	// Set once by SetDeviceLimitRejectedFunc and forwarded to every new
	// ConnTracker, like the limit funcs above.
	deviceLimitRejectedFunc func()

	// trackerRegistered prevents duplicate AppendTracker calls on the same
	// Router instance during Reload. Reset to false on full restart.
	trackerRegistered bool

	// userNameAliases maps non-UUID inbound usernames to the owning
	// user's UUID. Only naive produces such names: its inbound username
	// is the decimal user ID (see buildNaive), while the service-layer
	// limit lookups and CloseUserConnections are keyed by UUID. The map
	// is rebuilt whenever the user set is (re)applied; it is nil for
	// every other protocol, where the inbound name already is the UUID.
	userNameAliases atomic.Pointer[map[string]string]
}

func New(cfg config.KernelConfig) *SingBox {
	return &SingBox{cfg: cfg}
}

var _ kernel.Kernel = (*SingBox)(nil)

func (s *SingBox) Name() string { return "sing-box" }

func (s *SingBox) Capabilities() kernel.Capabilities {
	return kernel.Capabilities{
		PerUserSpeedLimit:    true,
		DeviceLimit:          true,
		BuiltInTrafficStats:  false,
		AliveIPTracking:      true,
		ForceCloseConnection: false,
		ForceCloseUser:       true,
	}
}

func (s *SingBox) Protocols() []string {
	return []string{
		"vmess", "vless", "trojan", "shadowsocks",
		"hysteria", "hysteria2", "tuic", "naive", "socks", "http", "anytls", "mieru",
	}
}

func (s *SingBox) Start(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := validateSingboxTransport(nodeConfig); err != nil {
		return err
	}

	// Built-in ad-blocking (v1.0.5): fetch the .srs rule-set before the
	// config is built. A failed download only warns — buildConfig skips
	// the ads rule when the file is absent, so the node keeps running.
	if s.cfg.BlockAds {
		if err := geodata.EnsureAdsRuleSet(geoDataDir(s.cfg)); err != nil {
			nlog.Core().Warn("ads rule-set unavailable, ad-blocking disabled for this start", "error", err)
		}
	}

	// Built-in route-block rules (v1.0.8): fetch the .srs rule-sets
	// before the config is built. Same warn-only contract as the ads
	// block — buildConfig skips a category rule whose file is absent,
	// so the node keeps running.
	if s.cfg.BlockPTTracker || s.cfg.BlockAntivirus || s.cfg.BlockCompetitor {
		if err := geodata.EnsureBlockRuleSets(geoDataDir(s.cfg)); err != nil {
			nlog.Core().Warn("block rule-set unavailable, route-block rules disabled for this start", "error", err)
		}
	}

	// Build and parse the replacement configuration BEFORE touching the
	// running instance: a parse-level bad config (bad transport, bad TLS
	// material, unknown option field) is rejected here while the old
	// instance keeps serving, instead of destroying a healthy node.
	cfgMap := buildConfig(s.cfg, nodeConfig, users, tls)
	data, err := json.Marshal(cfgMap)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	nlog.Core().Debug("sing-box config generated", "len", len(data))

	ctx, cancel := context.WithCancel(context.Background())
	ctx = include.Context(ctx)

	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		cancel()
		return fmt.Errorf("parse sing-box options: %w", err)
	}

	// The kernel interface promises that calling Start on an
	// already-running kernel stops the old instance first. Creating the
	// new instance before stopping the old one let the new listener
	// fail with EADDRINUSE on the still-bound port, so stop the old
	// instance (listeners closed, then drain, then hard close) before
	// creating the replacement.
	if s.box != nil {
		s.stop()
	}

	instance, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		cancel()
		return fmt.Errorf("create sing-box instance: %w", err)
	}

	if err := instance.Start(); err != nil {
		instance.Close()
		cancel()
		return fmt.Errorf("start sing-box: %w", err)
	}

	// New instance started successfully — swap state.
	s.box = instance
	s.ctx = ctx
	s.cancel = cancel
	s.users = users
	s.nodeConfig = nodeConfig
	s.tls = tls

	// Fresh tracker on full restart — but fold the old tracker's final
	// cumulative counters into it first. The old box has been stopped
	// (and drained) by this point, so its counters are final. Without
	// this, the service's delta computation loses all traffic accrued
	// since its last tick and the restarted-from-zero counters trip
	// its counter-reset inference.
	newTracker := NewConnTracker(0)
	if old := s.connTracker; old != nil {
		if cum, _, _ := old.GetUserTraffic(); len(cum) > 0 {
			newTracker.SeedCumulative(cum)
		}
	}
	s.connTracker = newTracker
	s.connTracker.SetUserMap(buildUserMap(users, nodeConfig))
	s.refreshUserNameAliasesLocked(nodeConfig, users)
	if s.speedLimitFunc != nil {
		s.connTracker.SetSpeedLimitFunc(s.trackerSpeedLimitFunc())
	}
	if s.deviceLimitFunc != nil {
		s.connTracker.SetDeviceLimitFunc(s.trackerDeviceLimitFunc())
	}
	if s.deviceLimitRejectedFunc != nil {
		s.connTracker.SetDeviceLimitRejectedFunc(s.deviceLimitRejectedFunc)
	}

	s.trackerRegistered = false
	s.registerTracker(ctx)

	nlog.Core().Debug("sing-box started", "users", len(users))
	return nil
}

// Reload hot-swaps the inbound users and routing rules without restarting the box.
// Routes, outbounds, and the connTracker stay alive so in-flight connections
// continue to be tracked correctly.
func (s *SingBox) Reload(nodeConfig *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return fmt.Errorf("not running")
	}

	if err := validateSingboxTransport(nodeConfig); err != nil {
		return err
	}

	cfgMap := buildConfig(s.cfg, nodeConfig, users, tls)
	data, err := json.Marshal(cfgMap)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	opts, err := singJSON.UnmarshalExtendedContext[option.Options](s.ctx, data)
	if err != nil {
		return fmt.Errorf("parse options: %w", err)
	}

	im := service.FromContext[adapter.InboundManager](s.ctx)
	if im == nil {
		return fmt.Errorf("inbound manager not available")
	}

	router := service.FromContext[adapter.Router](s.ctx)
	if router == nil {
		return fmt.Errorf("router not available")
	}

	// Previous configuration's inbounds, built lazily on the first
	// recreate failure so a failed recreate can restore the old inbound
	// instead of leaving the node with no listener. s.nodeConfig,
	// s.users and s.tls still hold the previous state here (they are
	// only assigned at the end of a successful Reload).
	var prevByTag map[string]option.Inbound
	prevLoaded := false
	prevInbounds := func() map[string]option.Inbound {
		if !prevLoaded {
			prevLoaded = true
			prevByTag = oldInboundOptions(s.cfg, s.nodeConfig, s.users, s.tls, s.ctx)
		}
		return prevByTag
	}

	// Update routing rules. A failure here must be reported, not merely
	// logged: returning success while the new rules are not in effect
	// would leave the service layer believing the reload worked and
	// skip its fallback path.
	if err := router.UpdateRules(opts.Route.Rules, opts.Route.RuleSet); err != nil {
		return fmt.Errorf("update routing rules: %w", err)
	}
	nlog.Core().Debug("sing-box routing reloaded")

	nopFactory := singLog.NewNOPFactory()

	// Configuration hash check for inbound reconstruction
	tlsChanged := !bytes.Equal(s.tls.CertPEM, tls.CertPEM) || !bytes.Equal(s.tls.KeyPEM, tls.KeyPEM)
	configChanged := tlsChanged || s.nodeConfig == nil || kernel.ComputeHash(nodeConfig, users) != kernel.ComputeHash(s.nodeConfig, s.users)

	for _, inb := range opts.Inbounds {
		tag := inb.Tag
		if !configChanged {
			if existing, ok := im.Get(tag); ok && existing.Type() == inb.Type {
				var err error
				switch v := existing.(type) {
				case adapter.UpdatableInbound[option.VMessUser]:
					if opts, ok := inb.Options.(*option.VMessInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.VLESSUser]:
					if opts, ok := inb.Options.(*option.VLESSInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.TrojanUser]:
					if opts, ok := inb.Options.(*option.TrojanInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.Hysteria2User]:
					if opts, ok := inb.Options.(*option.Hysteria2InboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableShadowsocksInbound:
					if opts, ok := inb.Options.(*option.ShadowsocksInboundOptions); ok {
						err = v.UpdateUsersByOptions(opts.Users)
					}
				case adapter.UpdatableInbound[option.TUICUser]:
					if opts, ok := inb.Options.(*option.TUICInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.AnyTLSUser]:
					if opts, ok := inb.Options.(*option.AnyTLSInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[option.MieruUser]:
					if opts, ok := inb.Options.(*option.MieruInboundOptions); ok {
						err = v.UpdateUsers(opts.Users)
					}
				case adapter.UpdatableInbound[auth.User]:
					switch opts := inb.Options.(type) {
					case *option.NaiveInboundOptions:
						err = v.UpdateUsers(opts.Users)
					case *option.SocksInboundOptions:
						err = v.UpdateUsers(opts.Users)
					case *option.HTTPMixedInboundOptions:
						err = v.UpdateUsers(opts.Users)
					}
				default:
					// Inbounds that do not implement any UpdatableInbound
					// (e.g. hysteria v1, mieru in builds where the inbound
					// is not updatable) must NOT be silently skipped: with
					// err left nil the loop would `continue` and a pure
					// user change would never reach the inbound. Fall
					// through to inbound reconstruction below.
					err = fmt.Errorf("inbound %s does not support incremental user update, recreating", tag)
				}
				if err == nil {
					continue
				}
				nlog.Core().Warn("incremental update failed, falling back to recreate", "tag", tag, "error", err)
			}
		}

		// Config mismatch or incremental update failure: Reconstruct Inbound.
		// Remove the existing inbound first so im.Create() can bind the same port.
		// im.Create() cannot atomically swap a TCP listener — it tries to start the
		// new socket before the old one is closed, causing "address already in use".
		// The brief listen gap (< 1 ms) is far less disruptive than a full restart.
		// If the create fails, recreateInbound restores the previous inbound.
		logger := nopFactory.NewLogger(fmt.Sprintf("inbound/%s[%s]", inb.Type, tag))
		if err := recreateInbound(s.ctx, im, router, logger, prevInbounds(), tag, inb.Type, inb.Options); err != nil {
			return fmt.Errorf("recreate inbound %s: %w", tag, err)
		}
	}

	// Remove inbounds that are absent from the new configuration. The
	// loop above only adds/updates the new set, so a protocol change
	// (the tag is protocol-derived) used to leave the old inbound
	// listening forever with its user set frozen at the moment of the
	// change — later removals, bans and UUID rotations never reached
	// it (ghost inbound).
	// (Skipped when the new config has no inbounds at all — an unknown
	// protocol makes buildInbound return nil — so a bad push cannot
	// strip a running node of every listener.)
	if len(opts.Inbounds) > 0 {
		newTags := make(map[string]bool, len(opts.Inbounds))
		for _, inb := range opts.Inbounds {
			newTags[inb.Tag] = true
		}
		for _, existing := range im.Inbounds() {
			if !newTags[existing.Tag()] {
				if err := im.Remove(existing.Tag()); err != nil {
					nlog.Core().Warn("sing-box: failed to remove stale inbound absent from new config", "tag", existing.Tag(), "error", err)
				} else {
					nlog.Core().Info("sing-box: removed stale inbound absent from new config", "tag", existing.Tag())
				}
			}
		}
	}

	// Trackers remain registered on the Router (which survives ReloadUsers).
	// Only update the user map — do NOT re-register or traffic is double-counted.
	if s.connTracker != nil {
		s.connTracker.SetUserMap(buildUserMap(users, nodeConfig))
	}
	s.refreshUserNameAliasesLocked(nodeConfig, users)

	nlog.Core().Debug("sing-box reloaded", "users", len(users))
	s.users = users
	s.nodeConfig = nodeConfig
	s.tls = tls
	return nil
}

// registerTracker wires the ConnTracker to the current Router exactly once.
// The ConnTracker handles both byte counting and optional rate limiting
// in a single wrapper, so no additional trackers are needed.
func (s *SingBox) registerTracker(ctx context.Context) {
	if s.trackerRegistered {
		return
	}
	router := service.FromContext[adapter.Router](ctx)
	if router == nil {
		return
	}
	if s.connTracker != nil {
		router.AppendTracker(s.connTracker)
	}
	s.trackerRegistered = true
}

func (s *SingBox) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stop()
}

func (s *SingBox) stop() {
	if s.box == nil {
		return
	}

	// Step 1: close all listen sockets so no new connections are accepted.
	// im.Close() sets m.started=false so the subsequent box.Close() call is a no-op
	// for inbounds (avoids double-close), but box.Close() still tears down routers
	// and outbounds.
	if im := service.FromContext[adapter.InboundManager](s.ctx); im != nil {
		_ = im.Close()
	}

	// Step 2: wait for in-flight connections to drain naturally (best-effort).
	if s.connTracker != nil {
		deadline := time.Now().Add(drainTimeout)
		for time.Now().Before(deadline) {
			if s.connTracker.ActiveCount() == 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// Step 3: hard-close everything that is still open.
	s.box.Close()
	s.box = nil
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
	s.ctx = nil
}

func (s *SingBox) IsRunning() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.box != nil
}

// connTrackerLocked returns the connTracker under a read-optimised lock.
func (s *SingBox) connTrackerSafe() *ConnTracker {
	s.mu.Lock()
	ct := s.connTracker
	s.mu.Unlock()
	return ct
}

// refreshUserNameAliasesLocked rebuilds the inbound-username → UUID
// alias table for the given node config and user set. Must be called
// with s.mu held, wherever the user set is (re)applied.
func (s *SingBox) refreshUserNameAliasesLocked(nc *model.NodeSpec, users []model.UserSpec) {
	if nc == nil || nc.Protocol != "naive" {
		s.userNameAliases.Store(nil)
		return
	}
	m := make(map[string]string, len(users))
	for _, u := range users {
		m[strconv.Itoa(u.ID)] = u.UUID
	}
	s.userNameAliases.Store(&m)
}

// canonicalUserName translates an inbound username to the user's UUID
// for UUID-keyed lookups. Names that already are UUIDs (every protocol
// except naive) pass through unchanged.
func (s *SingBox) canonicalUserName(name string) string {
	if p := s.userNameAliases.Load(); p != nil {
		if uuid, ok := (*p)[name]; ok {
			return uuid
		}
	}
	return name
}

// trackerSpeedLimitFunc wraps the injected speed-limit lookup so the
// ConnTracker, which only sees raw inbound usernames, resolves naive
// ID-string names to UUIDs before the UUID-keyed lookup runs.
func (s *SingBox) trackerSpeedLimitFunc() func(string) *rate.Limiter {
	fn := s.speedLimitFunc
	if fn == nil {
		return nil
	}
	return func(name string) *rate.Limiter {
		return fn(s.canonicalUserName(name))
	}
}

// trackerDeviceLimitFunc is trackerSpeedLimitFunc for the device-limit
// lookup.
func (s *SingBox) trackerDeviceLimitFunc() func(string) (int, bool) {
	fn := s.deviceLimitFunc
	if fn == nil {
		return nil
	}
	return func(name string) (int, bool) {
		return fn(s.canonicalUserName(name))
	}
}

// SetSpeedLimitFunc configures per-user bandwidth throttling.
func (s *SingBox) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.speedLimitFunc = fn
	if s.connTracker != nil {
		s.connTracker.SetSpeedLimitFunc(s.trackerSpeedLimitFunc())
	}
}

// SetDeviceLimitFunc configures per-user device limit gate-keeping.
// Connections exceeding the limit are rejected at connect time.
func (s *SingBox) SetDeviceLimitFunc(fn func(uuid string) (int, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deviceLimitFunc = fn
	if s.connTracker != nil {
		s.connTracker.SetDeviceLimitFunc(s.trackerDeviceLimitFunc())
	}
}

// SetDeviceLimitRejectedFunc configures the callback invoked once per
// connection rejected by the device-limit gate (TCP and UDP alike). It is
// stored so full restarts (which create a fresh ConnTracker) keep it, and
// forwarded to the current tracker when one exists.
func (s *SingBox) SetDeviceLimitRejectedFunc(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deviceLimitRejectedFunc = fn
	if s.connTracker != nil {
		s.connTracker.SetDeviceLimitRejectedFunc(fn)
	}
}

// UpdateGlobalDevices updates the global device state from panel (for multi-node).
func (s *SingBox) UpdateGlobalDevices(users map[int][]string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.connTracker != nil {
		s.connTracker.UpdateGlobalDevices(users)
	}
}

// ClearGlobalDevices clears the global device state (on WS disconnect).
func (s *SingBox) ClearGlobalDevices() {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.connTracker != nil {
		s.connTracker.ClearGlobalDevices()
	}
}

// ─── User management (non-disruptive) ───────────────────────────────────────

// AddUsers hot-swaps users into running inbounds. Zero connection disruption.
func (s *SingBox) AddUsers(users []model.UserSpec) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, fmt.Errorf("not running")
	}

	// Merge by ID, like xray: a new ID is added, and an existing ID
	// whose UUID rotated is updated in place. Deduplicating on ID alone
	// used to silently ignore UUID rotations, leaving the old UUID
	// valid and the new one unusable.
	merged, changed := mergeUsers(s.users, users)
	if changed == 0 {
		return 0, nil
	}

	if err := s.reloadInboundsLocked(merged); err != nil {
		return 0, err
	}
	s.users = merged
	return changed, nil
}

// RemoveUsers hot-swaps users out of running inbounds. Zero connection disruption
// for remaining users.
func (s *SingBox) RemoveUsers(users []model.UserSpec) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, fmt.Errorf("not running")
	}

	removeSet := make(map[int]struct{}, len(users))
	for _, u := range users {
		removeSet[u.ID] = struct{}{}
	}
	var kept []model.UserSpec
	removed := 0
	for _, u := range s.users {
		if _, rm := removeSet[u.ID]; rm {
			removed++
		} else {
			kept = append(kept, u)
		}
	}
	if removed == 0 {
		return 0, nil
	}

	if err := s.reloadInboundsLocked(kept); err != nil {
		return 0, err
	}
	s.users = kept
	return removed, nil
}

// UpdateUsers replaces the entire user set atomically via hot-swap.
func (s *SingBox) UpdateUsers(users []model.UserSpec) (added, removed int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.box == nil {
		return 0, 0, fmt.Errorf("not running")
	}

	toAdd, toRemove := kernel.UserDiff(s.users, users)
	added, removed = len(toAdd), len(toRemove)

	if added == 0 && removed == 0 {
		// Only limits may have changed — update tracker map.
		if s.connTracker != nil {
			s.connTracker.SetUserMap(buildUserMap(users, s.nodeConfig))
		}
		s.refreshUserNameAliasesLocked(s.nodeConfig, users)
		s.users = users
		return 0, 0, nil
	}

	if err = s.reloadInboundsLocked(users); err != nil {
		return 0, 0, err
	}
	s.users = users
	return
}

// reloadInboundsLocked hot-swaps inbound users using UpdatableInbound.
// Must be called with s.mu held.
func (s *SingBox) reloadInboundsLocked(users []model.UserSpec) error {
	cfgMap := buildConfig(s.cfg, s.nodeConfig, users, s.tls)
	data, err := json.Marshal(cfgMap)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	opts, err := singJSON.UnmarshalExtendedContext[option.Options](s.ctx, data)
	if err != nil {
		return fmt.Errorf("parse options: %w", err)
	}

	im := service.FromContext[adapter.InboundManager](s.ctx)
	if im == nil {
		return fmt.Errorf("inbound manager not available")
	}

	router := service.FromContext[adapter.Router](s.ctx)
	if router == nil {
		return fmt.Errorf("router not available")
	}

	nopFactory := singLog.NewNOPFactory()

	// Previous configuration's inbounds, built lazily on the first
	// recreate failure (see Reload). s.users still holds the pre-update
	// user set here; callers assign the new set only after success.
	var prevByTag map[string]option.Inbound
	prevLoaded := false
	prevInbounds := func() map[string]option.Inbound {
		if !prevLoaded {
			prevLoaded = true
			prevByTag = oldInboundOptions(s.cfg, s.nodeConfig, s.users, s.tls, s.ctx)
		}
		return prevByTag
	}

	for _, inb := range opts.Inbounds {
		tag := inb.Tag
		if existing, ok := im.Get(tag); ok && existing.Type() == inb.Type {
			var err error
			switch v := existing.(type) {
			case adapter.UpdatableInbound[option.VMessUser]:
				if opts, ok := inb.Options.(*option.VMessInboundOptions); ok {
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.VLESSUser]:
				if opts, ok := inb.Options.(*option.VLESSInboundOptions); ok {
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.TrojanUser]:
				if opts, ok := inb.Options.(*option.TrojanInboundOptions); ok {
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.Hysteria2User]:
				if opts, ok := inb.Options.(*option.Hysteria2InboundOptions); ok {
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableShadowsocksInbound:
				if opts, ok := inb.Options.(*option.ShadowsocksInboundOptions); ok {
					err = v.UpdateUsersByOptions(opts.Users)
				}
			case adapter.UpdatableInbound[option.TUICUser]:
				if opts, ok := inb.Options.(*option.TUICInboundOptions); ok {
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.AnyTLSUser]:
				if opts, ok := inb.Options.(*option.AnyTLSInboundOptions); ok {
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[option.MieruUser]:
				if opts, ok := inb.Options.(*option.MieruInboundOptions); ok {
					err = v.UpdateUsers(opts.Users)
				}
			case adapter.UpdatableInbound[auth.User]:
				switch opts := inb.Options.(type) {
				case *option.NaiveInboundOptions:
					err = v.UpdateUsers(opts.Users)
				case *option.SocksInboundOptions:
					err = v.UpdateUsers(opts.Users)
				case *option.HTTPMixedInboundOptions:
					err = v.UpdateUsers(opts.Users)
				}
			default:
				// Same silent-skip guard as Reload: an inbound without
				// an UpdatableInbound implementation must fall back to
				// reconstruction instead of being skipped with err == nil.
				err = fmt.Errorf("inbound %s does not support incremental user update, recreating", tag)
			}
			if err == nil {
				continue
			}
			nlog.Core().Warn("incremental update failed, recreating inbound", "tag", tag, "error", err)
		}

		logger := nopFactory.NewLogger(fmt.Sprintf("inbound/%s[%s]", inb.Type, tag))
		if err := recreateInbound(s.ctx, im, router, logger, prevInbounds(), tag, inb.Type, inb.Options); err != nil {
			return fmt.Errorf("recreate inbound %s: %w", tag, err)
		}
	}

	if s.connTracker != nil {
		s.connTracker.SetUserMap(buildUserMap(users, s.nodeConfig))
	}
	s.refreshUserNameAliasesLocked(s.nodeConfig, users)

	nlog.Core().Debug("sing-box users hot-swapped", "users", len(users))
	return nil
}

// ─── Observability ──────────────────────────────────────────────────────────
func (s *SingBox) GetUserTraffic(_ context.Context) (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int, err error) {
	ct := s.connTrackerSafe()
	if ct == nil {
		return nil, nil, 0, nil
	}
	traffic, aliveIPs, connCount = ct.GetUserTraffic()
	return traffic, aliveIPs, connCount, nil
}

// CloseConnection force-closes a specific connection by its ID.
func (s *SingBox) CloseConnection(_ context.Context, connID string) error {
	ct := s.connTrackerSafe()
	if ct == nil {
		return fmt.Errorf("not running")
	}
	if !ct.CloseByID(connID) {
		nlog.Core().Debug("CloseConnection: connection not found (already closed?)", "id", connID)
	}
	return nil
}

// CloseUserConnections terminates all connections for a user UUID.
func (s *SingBox) CloseUserConnections(_ context.Context, uuid string) error {
	ct := s.connTrackerSafe()
	if ct == nil {
		return nil
	}
	ct.CloseByUUID(uuid)
	// Naive connections are registered under the user's ID string, not
	// the UUID (see buildNaive); close those registrations too.
	if p := s.userNameAliases.Load(); p != nil {
		for alias, userUUID := range *p {
			if userUUID == uuid {
				ct.CloseByUUID(alias)
			}
		}
	}
	return nil
}

// oldInboundOptions builds and parses the previous configuration and
// returns its inbounds keyed by tag, for best-effort restoration when
// recreating an inbound fails. Returns nil when the previous
// configuration cannot be rebuilt.
func oldInboundOptions(kcfg config.KernelConfig, prevConfig *model.NodeSpec, prevUsers []model.UserSpec, prevTLS kernel.TLSCert, ctx context.Context) map[string]option.Inbound {
	if prevConfig == nil {
		return nil
	}
	data, err := json.Marshal(buildConfig(kcfg, prevConfig, prevUsers, prevTLS))
	if err != nil {
		return nil
	}
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, data)
	if err != nil {
		return nil
	}
	m := make(map[string]option.Inbound, len(opts.Inbounds))
	for _, inb := range opts.Inbounds {
		m[inb.Tag] = inb
	}
	return m
}

// recreateInbound replaces the inbound registered under tag with the
// given type/options. The existing inbound is removed first so Create
// can bind the same port. If creating the replacement fails, the
// previous inbound (from prev, keyed by tag) is restored on a
// best-effort basis so the node does not end up with no listener for
// the tag; the create error is returned either way, and a restore
// failure is only logged.
func recreateInbound(ctx context.Context, im adapter.InboundManager, router adapter.Router, logger singLog.ContextLogger, prev map[string]option.Inbound, tag, inboundType string, options any) error {
	_ = im.Remove(tag) // ignore error when tag doesn't exist yet
	if err := im.Create(ctx, router, logger, tag, inboundType, options); err != nil {
		if old, ok := prev[tag]; ok {
			if rerr := im.Create(ctx, router, logger, tag, old.Type, old.Options); rerr != nil {
				nlog.Core().Warn("sing-box: failed to restore previous inbound after recreate failure", "tag", tag, "error", rerr)
			} else {
				nlog.Core().Warn("sing-box: recreate failed, restored previous inbound", "tag", tag)
			}
		}
		return err
	}
	return nil
}

// mergeUsers merges incoming user specs into the current list by ID and
// reports how many entries changed (new IDs plus UUID rotations on
// existing IDs). Unchanged IDs are left untouched. The merged list keeps
// the current users' order, with new users appended.
func mergeUsers(current, incoming []model.UserSpec) (merged []model.UserSpec, changed int) {
	byID := make(map[int]int, len(current))
	merged = append([]model.UserSpec{}, current...)
	for i, u := range merged {
		byID[u.ID] = i
	}
	for _, u := range incoming {
		if idx, exists := byID[u.ID]; exists {
			if merged[idx].UUID != u.UUID {
				merged[idx] = u
				changed++
			}
			continue
		}
		byID[u.ID] = len(merged)
		merged = append(merged, u)
		changed++
	}
	return merged, changed
}

// buildUserMap creates an inbound-name→userID mapping used by
// ConnTracker to attribute connections to the correct user. Almost all
// sing-box protocols use the user's UUID as the inbound name/username.
// The exception is naive, whose inbound username is the decimal user ID
// (see buildNaive): for naive nodes the ID string is registered as an
// alias for the same user, otherwise the tracker sees metadata.User =
// "<id>", misses every lookup, and naive traffic, alive IPs and device
// state are never attributed. (Credentials are unchanged — this is
// purely a lookup-side alias.)
func buildUserMap(users []model.UserSpec, nc *model.NodeSpec) map[string]int {
	m := make(map[string]int, len(users))
	for _, u := range users {
		m[u.UUID] = u.ID
	}
	if nc != nil && nc.Protocol == "naive" {
		for _, u := range users {
			m[strconv.Itoa(u.ID)] = u.ID
		}
	}
	return m
}
