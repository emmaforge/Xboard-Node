package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/cert"
	"github.com/cedar2025/xboard-node/internal/cert/dnsproviders"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/singbox"
	"github.com/cedar2025/xboard-node/internal/kernel/xray"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/monitor"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/tracker"
)

// certManager is the certificate surface Service depends on. The concrete
// *cert.Manager implements it; tests substitute a fake so renewal and
// file-change handling can be exercised without ACME.
type certManager interface {
	Start(context.Context) error
	Stop()
	Reconfigure(context.Context, config.CertConfig) (bool, error)
	TLSCert() kernel.TLSCert
	CertRenewed() bool
	HasCert() bool
	CheckFileChanged() bool
}

type Service struct {
	cfg          *config.Config
	source       controlplane.Source
	sink         controlplane.Sink
	kernel       kernel.Kernel
	tracker      *tracker.Tracker
	limiter      *limiter.Limiter
	speedTracker *limiter.SpeedTracker
	cert         certManager

	lastConfig *model.NodeSpec
	lastUsers  []model.UserSpec

	// pendingKernelSync means service state (lastUsers, limiter, device
	// limits, tombstones) has landed but the kernel may not reflect it
	// yet: the kernel was stopped when the update arrived, a kernel
	// user operation failed, or a rollback could not be confirmed in
	// the kernel. Only a full kernel sync clears it — startKernel
	// success, a successful UpdateUsers, or the trackAndEnforce
	// reconciliation below. Partial operations (AddUsers/RemoveUsers)
	// must NOT clear it, because they cannot remove a stale kernel
	// entry left by an earlier failure. Main-loop goroutine only.
	pendingKernelSync bool

	// removedUserUUIDs remembers UUIDs of users removed from lastUsers, so
	// trackAndEnforce can still kill their surviving connections (the
	// kernel only knows a connection by UUID/email, and a removed user is
	// no longer in lastUsers). Entries are pruned once the user has no
	// alive IPs and no traffic left. Only touched from the main loop
	// goroutine (applyUser*/trackAndEnforce), so no extra lock is needed.
	removedUserUUIDs map[int]string

	// nodeLog is the logger with node context for this service instance.
	nodeLog *nlog.NodeLog

	// appliedState tracks the configuration and users that are currently
	// successfully running in the kernel.
	appliedState struct {
		Config *model.NodeSpec
		Users  []model.UserSpec
		TLS    kernel.TLSCert
	}

	pushInterval int // seconds
	pullInterval int // seconds

	// Near-quota adaptive reporting state. nearQuotaUsers holds the
	// IDs of users carrying the panel's near-quota hint; it is
	// main-loop goroutine only (every user-state landing path runs
	// there). anyNearQuota/nearQuotaCount mirror it for readers off
	// the main loop (buildMetrics via the WS ping goroutine) and for
	// the report-interval decision. While any user is near quota
	// (and adaptive reporting is not disabled in config) the report
	// timer runs at fastReportInterval instead of pushInterval.
	nearQuotaUsers map[int]bool
	anyNearQuota   atomic.Bool
	nearQuotaCount atomic.Int64

	lastUserHash   string     // hash of user list for change detection
	lastConfigHash string     // hash of full config for change detection
	pullBackoff    apiBackoff // backoff for panel pull failures
	pushBackoff    apiBackoff // backoff for panel push failures

	// Report-batch state for traffic reporting. pendingReportID is the
	// id of the delta batch currently in the flush/retry cycle: it is
	// minted when a new batch is flushed, kept while a failed batch is
	// restored and re-sent, and cleared once a send succeeds, so a
	// deduping panel can recognise a retry of the same batch.
	// restAliveHash is the alive-IP snapshot hash last confirmed sent
	// in a REST report. Both are touched by the report goroutine as
	// well as the main loop, so they are guarded by reportMu.
	reportMu        sync.Mutex
	pendingReportID string
	restAliveHash   string
	// restAliveSentAt is when a REST report last confirmed carrying
	// the alive snapshot; drives the periodic force-resend below.
	restAliveSentAt time.Time

	// wsAliveHash is the alive-IP snapshot hash last confirmed queued
	// via the WS device report. Main-loop goroutine only (device
	// ticker and handleWSStatus), so no lock is needed. Reset on WS
	// (re)connect: the panel clears its per-node device state when a
	// node re-authenticates, so the current snapshot must be re-sent
	// even if it has not changed.
	wsAliveHash string
	// wsAliveSentAt is when the WS device report last confirmed
	// queueing the alive snapshot; drives the periodic force-resend.
	wsAliveSentAt time.Time

	// pushActive prevents overlapping push/pull goroutines.
	pushActive atomic.Bool
	pullActive atomic.Bool
	// pullResults delivers async pullViaAPI results back to the main goroutine.
	pullResults chan pullResult

	wsClient         controlplane.PushClient        // Push client (nil if push is not enabled)
	wsEvents         chan controlplane.Event        // receives data events from push transport
	wsStatusCh       chan controlplane.StatusChange // receives push connectivity notifications
	wsCancel         context.CancelFunc             // cancels the WS client goroutine
	wsDisconnectAt   time.Time                      // when WS last disconnected (zero if connected)
	wsResyncPending  atomic.Bool
	machineMailbox   *controlplane.NodeMailbox
	machineMailboxCh <-chan struct{}

	// stateEpoch counts how many times users/config state has been
	// applied on the main loop (WS events and pull results). A pull
	// captures the epoch when its fetch starts; if the epoch moved
	// before the result is applied, the snapshot may be older than
	// state a WS event already delivered, and applying it would roll
	// the service back. Main-loop goroutine only.
	stateEpoch uint64

	// configSyncPending means a config update was received but the
	// kernel apply (Reload, or the fallback Start) failed, so
	// lastConfig/lastConfigHash still hold the previous config. The
	// track tick re-pulls while it is set: the pulled config's hash
	// differs from the retained old hash, so applyPullResult applies
	// it again. Cleared by any successful config apply, or by a pull
	// that confirms the panel config matches lastConfigHash again.
	// Main-loop goroutine only.
	configSyncPending bool

	// metricsMu: lastUsers, lastConfig, wsClient, wsDisconnectAt (buildMetrics vs main loop).
	metricsMu sync.RWMutex
}

// pullResult carries the outcome of an async pullViaAPI back to the main goroutine.
type pullResult struct {
	config      *model.NodeSpec
	users       []model.UserSpec
	configHash  string
	userHash    string
	certChanged bool
	// epoch is the Service.stateEpoch captured when the fetch started.
	epoch uint64
}

// apiBackoff implements simple exponential backoff for API failures.
type apiBackoff struct {
	mu            sync.Mutex
	skipRemaining int
}

func (b *apiBackoff) shouldSkip() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.skipRemaining > 0 {
		b.skipRemaining--
		return true
	}
	return false
}

func (b *apiBackoff) onSuccess() {
	b.mu.Lock()
	b.skipRemaining = 0
	b.mu.Unlock()
}

func (b *apiBackoff) onFailure() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.skipRemaining <= 0 {
		b.skipRemaining = 1
	} else if b.skipRemaining < 8 {
		b.skipRemaining *= 2
	}
}

func New(cfg *config.Config) *Service {
	var cp controlplane.ControlPlane
	if cfg.IsStandalone() {
		cp = controlplane.NewLocalControlPlane(cfg)
	} else {
		cp = controlplane.NewPanelControlPlane(cfg.Panel, cfg.WS, cfg.Kernel)
	}
	return newService(cfg, cp)
}

// NewWithControlPlane creates a Service with an externally-provided
// ControlPlane. Used by the machine orchestrator to inject a
// MachinePanelControlPlane with WS mux routing.
func NewWithControlPlane(cfg *config.Config, cp controlplane.ControlPlane) *Service {
	return newService(cfg, cp)
}

func newService(cfg *config.Config, cp controlplane.ControlPlane) *Service {
	certMgr := cert.NewManager(cfg.Cert)

	var k kernel.Kernel
	switch cfg.Kernel.Type {
	case "singbox":
		k = singbox.New(cfg.Kernel)
	case "xray":
		k = xray.New(cfg.Kernel)
	default:
		nlog.Core().Warn("unsupported kernel type, defaulting to sing-box", "type", cfg.Kernel.Type)
		k = singbox.New(cfg.Kernel)
	}

	l := limiter.New()
	st := limiter.NewSpeedTracker(l)

	// Device-limit rejections feed the limiter's device_limit_events
	// counter (previously always zero: kernels had no callback to report
	// rejections through). Both kernels expose the setter; sing-box
	// re-applies it to each new tracker on Start, xray to each new
	// dispatcher, so wiring once here covers restarts.
	if setter, ok := k.(interface{ SetDeviceLimitRejectedFunc(func()) }); ok {
		setter.SetDeviceLimitRejectedFunc(l.RecordDeviceLimitEvent)
	}

	return &Service{
		cfg:    cfg,
		source: cp,
		sink:   cp,
		kernel: k,
		// Speed calculation must divide by the actual track tick, not a
		// hardcoded 10s (B4). NewWithInterval falls back to 10s when the
		// config value is unset or invalid.
		tracker:      tracker.NewWithInterval(cfg.Node.TrackInterval),
		limiter:      l,
		speedTracker: st,
		cert:         certMgr,
		wsEvents:     make(chan controlplane.Event, 16),
		wsStatusCh:   make(chan controlplane.StatusChange, 4),
		pullResults:  make(chan pullResult, 1),
	}
}

func (s *Service) Run(ctx context.Context) error {
	// Start cert manager (handles auto-TLS or manual cert verification)
	if err := s.cert.Start(ctx); err != nil {
		return fmt.Errorf("cert manager: %w", err)
	}
	defer s.cert.Stop()

	// Handshake: get WS config + initial data in one call
	if err := s.initialSetup(ctx); err != nil {
		return fmt.Errorf("initial setup: %w", err)
	}
	defer s.kernel.Stop()

	// Set up tickers
	trackTicker := time.NewTicker(time.Duration(s.cfg.Node.TrackInterval) * time.Second)
	pullInterval := time.Duration(s.pullInterval) * time.Second
	pullTicker := time.NewTicker(pullInterval)
	deviceReportTicker := time.NewTicker(time.Duration(s.cfg.Node.DeviceReportInterval) * time.Second)

	// Traffic reporting runs on a timer, not a fixed ticker, so the
	// cadence can adapt: normally the push interval, but
	// fastReportInterval while any user carries the panel's
	// near-quota hint (see desiredReportInterval). Only the cadence
	// changes — pushReportAsync, tracker delta flush/restore and
	// report_id dedup are exactly the pre-existing path, so interval
	// switches cannot double-count or lose traffic. The initial
	// user set is already loaded, so a node starting with a
	// near-quota user reports fast from the first cycle.
	reportInterval := s.desiredReportInterval()
	lastReportAt := time.Now()
	var lastIntervalLog time.Time
	reportTimer := time.NewTimer(reportInterval)

	// WS discovery: when in REST-only mode, periodically re-handshake to check
	// if WS has been enabled. When WS is disconnected for too long, re-check
	// if it's still available.
	wsDiscoveryTicker := time.NewTicker(time.Duration(s.cfg.WS.DiscoveryInterval) * time.Second)

	defer trackTicker.Stop()
	defer reportTimer.Stop()
	defer pullTicker.Stop()
	defer deviceReportTicker.Stop()
	defer wsDiscoveryTicker.Stop()

	s.startWSClient(ctx)

	for {
		select {
		case <-ctx.Done():
			s.pushReportSync()
			return nil

		case <-trackTicker.C:
			s.trackAndEnforce(ctx)

		case <-reportTimer.C:
			lastReportAt = time.Now()
			s.pushReportAsync()
			reportTimer.Reset(reportInterval)

		case <-deviceReportTicker.C:
			s.reportDevices()

		case <-pullTicker.C:
			// When WebSocket is connected, skip REST polling entirely.
			// Config/user updates arrive via WS push.
			if s.wsClient == nil || !s.wsClient.IsConnected() {
				nlog.Core().Debug("polling from API (ws not connected)")
				s.pullViaAPIAsync(ctx)
			}

		case result := <-s.pullResults:
			s.applyPullResult(ctx, result)

		case <-wsDiscoveryTicker.C:
			s.wsDiscovery(ctx)

		case status := <-s.wsStatusCh:
			s.handleWSStatus(ctx, status)

		case <-s.machineMailboxCh:
			s.drainMachineMailbox(ctx)

		case event := <-s.wsEvents:
			s.handleWSEvent(ctx, event)
		}

		// Reconcile the report cadence after every event: hint state
		// only changes on this goroutine (user sync landings), so
		// checking here catches every transition without another
		// goroutine or timer. The next deadline is anchored at the
		// last report attempt (lastReportAt + new interval), so
		// entering fast mode late in a base cycle reports almost
		// immediately instead of waiting a further fast interval,
		// while hint flapping can never make two reports closer
		// than the fast interval: every deadline is at least
		// lastReportAt+fastReportInterval in fast mode, and a
		// deadline already in the past fires once, immediately.
		if desired := s.desiredReportInterval(); desired != reportInterval {
			reportInterval = desired
			reportTimer.Reset(reportDelay(lastReportAt, reportInterval, time.Now()))
			// Throttle the transition log: a flapping hint must not
			// turn into a log flood (report cadence itself is
			// already floored by fastReportInterval).
			if time.Since(lastIntervalLog) >= time.Minute {
				lastIntervalLog = time.Now()
				nlog.Core().Info("adaptive traffic report interval changed",
					"interval", reportInterval.String(),
					"near_quota_users", s.nearQuotaCount.Load())
			}
		}
	}
}

func (s *Service) initialSetup(ctx context.Context) error {
	// Register speed limit lookup with kernel unconditionally (before push/poll branch).
	s.kernel.SetSpeedLimitFunc(s.speedTracker.GetLimiter)
	s.kernel.SetDeviceLimitFunc(s.limiter.GetDeviceLimitByUUID)
	// NOTE (device_limit_events): the lookup above cannot observe the
	// kernel's accept/reject decision, so rejected connections are not
	// counted yet. The counting entry point is
	// limiter.Limiter.RecordDeviceLimitEvent; the kernel side must call
	// it from its device-gate rejection paths (see that method's doc
	// for the exact call sites) once the Kernel interface gains a
	// rejection callback. Until then limits.device_limit_events stays 0
	// by construction, not by measurement.

	bootstrap, err := s.source.Initial(ctx, s.wsMetrics, s.wsEvents, s.wsStatusCh)
	if err != nil {
		return err
	}

	if s.cfg.Node.PushInterval == 0 && bootstrap.PushInterval > 0 {
		s.pushInterval = bootstrap.PushInterval
	} else {
		s.pushInterval = s.cfg.Node.PushInterval
	}
	if s.pushInterval == 0 {
		s.pushInterval = 60
	}

	if s.cfg.Node.PullInterval == 0 && bootstrap.PullInterval > 0 {
		s.pullInterval = bootstrap.PullInterval
	} else {
		s.pullInterval = s.cfg.Node.PullInterval
	}
	if s.pullInterval == 0 {
		s.pullInterval = 60
	}

	if bootstrap.Push != nil {
		s.wsClient = bootstrap.Push
	}
	s.machineMailbox = bootstrap.Mailbox
	if s.machineMailbox != nil {
		s.machineMailboxCh = s.machineMailbox.NotifyCh()
	}
	if bootstrap.Config == nil {
		if bootstrap.Push != nil {
			// In machine mode a shared WS client may be available before the first
			// per-node snapshot arrives. In that case we wait for subsequent WS/REST
			// updates instead of failing startup.
			return nil
		}
		return fmt.Errorf("initial config is nil")
	}
	if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), bootstrap.Config, s.cert.TLSCert()); err != nil {
		return err
	}

	s.metricsMu.Lock()
	s.lastConfig = bootstrap.Config
	s.metricsMu.Unlock()
	s.lastConfigHash = computeConfigHash(bootstrap.Config)
	s.updateUserState(bootstrap.Users)

	nlog.Core().Info("initial snapshot ready",
		"protocol", bootstrap.Config.Protocol,
		"port", bootstrap.Config.ServerPort,
		"users", len(bootstrap.Users),
	)

	if len(bootstrap.Users) == 0 {
		nlog.Core().Warn("no users, kernel will not start until users are available")
		// Panel certificate settings must still be applied even with
		// no users: otherwise a panel cert_config (or a legacy
		// domain/auto_tls change) arriving with the first, empty
		// snapshot is silently skipped until users appear.
		s.applyRemoteOverrides(ctx, bootstrap.Config)
		s.markMailboxReadyAndDrain(ctx)
		return nil
	}

	s.applyRemoteOverrides(ctx, bootstrap.Config)
	if !s.startKernel(bootstrap.Config, bootstrap.Users) {
		return fmt.Errorf("start kernel")
	}
	s.markMailboxReadyAndDrain(ctx)
	return nil
}

// applyRemoteOverrides updates service-level settings (log level, cert config)
// from the panel's NodeConfig. Returns true if cert paths changed (kernel restart needed).
func (s *Service) applyRemoteOverrides(ctx context.Context, nc *model.NodeSpec) bool {
	if nc == nil {
		return false
	}

	// Dynamic Log Level (Kernel)
	if nc.KernelLogLevel != "" && nc.KernelLogLevel != s.cfg.Kernel.LogLevel {
		nlog.Core().Info("cert: kernel log level override", "old", s.cfg.Kernel.LogLevel, "new", nc.KernelLogLevel)
		s.cfg.Kernel.LogLevel = nc.KernelLogLevel
	}

	// Certificate configuration from panel (panel-first: takes precedence over local config)
	if nc.CertConfig != nil {
		return s.applyNodeCert(ctx, nc.CertConfig)
	}

	// Legacy fields (deprecated: prefer cert_config). A change here must
	// reach the cert manager via Reconfigure, not just mutate local
	// config: otherwise the running ACME/file/self-signed setup keeps
	// serving the old domain/policy until the next restart, while the
	// panel already believes the new one applies. On Reconfigure
	// failure the local config is left untouched (the manager itself
	// restores its old state) and false is returned.
	if nc.AutoTLS != s.cfg.Cert.AutoTLS || (nc.Domain != "" && nc.Domain != s.cfg.Cert.Domain) {
		newCert := s.cfg.Cert
		if nc.AutoTLS != s.cfg.Cert.AutoTLS {
			nlog.Core().Info("cert: auto_tls policy changed (deprecated field)", "new", nc.AutoTLS)
			newCert.AutoTLS = nc.AutoTLS
		}
		if nc.Domain != "" && nc.Domain != s.cfg.Cert.Domain {
			nlog.Core().Info("cert: domain changed (deprecated field)", "new", nc.Domain)
			newCert.Domain = nc.Domain
		}
		changed, err := s.cert.Reconfigure(ctx, newCert)
		if err != nil {
			nlog.Core().Error("failed to apply legacy cert fields", "error", err)
			return false
		}
		s.cfg.Cert = newCert
		return changed
	}

	return false
}

// applyPanelCert converts a panel CertConfig into the local config format and
// reconfigures the cert manager. Reports whether cert paths changed.
func (s *Service) applyNodeCert(ctx context.Context, newCfg *config.CertConfig) bool {
	if newCfg == nil {
		return false
	}
	cfgCopy := *newCfg
	cfgCopy.CertDir = s.cfg.Cert.CertDir

	changed, err := s.cert.Reconfigure(ctx, cfgCopy)
	if err != nil {
		nlog.Core().Error("failed to apply runtime cert config", "mode", cfgCopy.CertMode, "error", err)
		return false
	}
	s.cfg.Cert = cfgCopy
	if changed {
		msg := fmt.Sprintf("cert: material updated, has_cert=%v", s.cert.HasCert())
		if s.nodeLog != nil {
			s.nodeLog.Info(msg)
		} else {
			nlog.Core().Info(msg)
		}
	}
	return changed
}

// startWSClient starts the push client goroutine if a client is configured.
func (s *Service) startWSClient(ctx context.Context) {
	if s.wsClient == nil {
		return
	}
	wsCtx, wsCancel := context.WithCancel(ctx)
	s.wsCancel = wsCancel
	go s.wsClient.Run(wsCtx)
}

func (s *Service) markMailboxReadyAndDrain(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	// Seed mailbox with bootstrap state so delta events can be applied
	// incrementally instead of always triggering REST reconciliation.
	s.metricsMu.RLock()
	users := s.lastUsers
	config := s.lastConfig
	s.metricsMu.RUnlock()
	s.machineMailbox.SeedBaseline(users, config)
	s.machineMailbox.MarkReady()
	s.drainMachineMailbox(ctx)
}

func (s *Service) drainMachineMailbox(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	state := s.machineMailbox.DrainIfReady()
	if state.HasConfig {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: state.Config})
	}
	if state.HasUsers {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUsers, Users: state.Users})
	}
	if state.HasDevices {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncDevices, DeviceUsers: state.DeviceUsers})
	}
	if state.NeedsReconcile {
		s.requestWSResync(ctx, "machine_mailbox_reconcile")
	}
}

func (s *Service) requestWSResync(ctx context.Context, reason string) {
	if !s.wsResyncPending.CompareAndSwap(false, true) {
		return
	}
	if s.nodeLog != nil {
		s.nodeLog.Warn("ws state may be stale, scheduling REST reconciliation", "reason", reason)
	} else {
		nlog.Core().Warn("ws state may be stale, scheduling REST reconciliation", "reason", reason)
	}
	s.pullViaAPIAsync(ctx)
}

func (s *Service) wsMetrics() map[string]interface{} {
	status := monitor.Collect()
	m := s.buildMetrics(status)
	m["kernel_status"] = s.kernel.IsRunning()
	return m
}

// handleWSStatus reacts to WS connectivity changes.

// - On disconnect: record timestamp, immediately REST poll.
// - On reconnect: clear disconnect timestamp, REST poll to catch missed events.
func (s *Service) handleWSStatus(ctx context.Context, status controlplane.StatusChange) {
	if status.NeedsResync {
		s.requestWSResync(ctx, "drop_detected")
	}
	if status.Connected {
		s.metricsMu.Lock()
		s.wsDisconnectAt = time.Time{}
		s.metricsMu.Unlock()
		// The panel clears its per-node device state when a node
		// (re)authenticates, so force the next device report to
		// re-send the current alive-IP snapshot even if unchanged.
		s.wsAliveHash = ""
		s.wsAliveSentAt = time.Time{}
		// Use nodeLog if available, otherwise core
		if s.nodeLog != nil {
			s.nodeLog.Info("ws connected")
		} else {
			nlog.Core().Info("ws connected")
		}
		// After reconnect, proactively pull once to ensure we haven't missed
		// any updates during the disconnection window.
		s.pullViaAPIAsync(ctx)
	} else {
		s.metricsMu.Lock()
		if s.wsDisconnectAt.IsZero() {
			s.wsDisconnectAt = time.Now()
		}
		s.metricsMu.Unlock()
		if s.nodeLog != nil {
			s.nodeLog.Info("ws disconnected")
		} else {
			nlog.Core().Info("ws disconnected")
		}
		// Clear global device state on disconnect
		s.kernel.ClearGlobalDevices()
		s.pullViaAPIAsync(ctx)
	}
}

// wsDiscovery periodically checks WS availability:
//
//  1. REST-only mode (wsClient == nil): Re-handshake to check if panel now has
//     WS enabled. If so, create and start a WS client. This handles the case
//     where WS was not enabled at startup but enabled later.
//
//  2. WS disconnected for >10 min: Re-handshake to check if WS config changed.
//     If WS is now disabled, stop the WS client and switch to REST-only.
//     If WS config changed (different URL/channel), restart with new config.
func (s *Service) wsDiscovery(ctx context.Context) {
	if !s.source.SupportsDiscovery() {
		return
	}

	needsCheck := false
	if s.wsClient == nil {
		needsCheck = true
		nlog.Core().Debug("push discovery: no push client, checking if control plane enabled push")
	} else if !s.wsDisconnectAt.IsZero() && time.Since(s.wsDisconnectAt) > 10*time.Minute {
		needsCheck = true
		nlog.Core().Debug("push discovery: push disconnected for >10min, re-checking")
	}
	if !needsCheck {
		return
	}

	pushClient, err := s.source.Discover(ctx, s.wsMetrics, s.wsEvents, s.wsStatusCh)
	if err != nil {
		nlog.Core().Debug("push discovery failed", "error", err)
		return
	}
	if s.source.SupportsPolling() {
		s.pullViaAPIAsync(ctx)
	}

	if pushClient != nil {
		if s.wsClient == nil {
			nlog.Core().Info("push discovery: control plane enabled push, creating client")
			s.metricsMu.Lock()
			s.wsClient = pushClient
			s.wsDisconnectAt = time.Time{}
			s.metricsMu.Unlock()
			s.startWSClient(ctx)
		} else if !s.wsClient.IsConnected() {
			// Discovery only runs after a >10min disconnect, so
			// reaching here with a fresh client and a dead old one
			// used to discard the new client and keep polling with
			// the dead one. Cancel the old client and adopt the new
			// one instead.
			nlog.Core().Info("push discovery: replacing disconnected push client with newly discovered one")
			if s.wsCancel != nil {
				s.wsCancel()
			}
			s.metricsMu.Lock()
			s.wsClient = pushClient
			s.wsDisconnectAt = time.Time{}
			s.metricsMu.Unlock()
			s.startWSClient(ctx)
		} else {
			nlog.Core().Debug("push discovery: existing push client still connected, discarding discovered client")
		}
	} else if s.wsClient != nil {
		nlog.Core().Info("push discovery: control plane disabled push, switching to polling")
		if s.wsCancel != nil {
			s.wsCancel()
		}
		s.metricsMu.Lock()
		s.wsClient = nil
		s.wsDisconnectAt = time.Time{}
		s.metricsMu.Unlock()
		s.wsCancel = nil
	}
}

// handleWSEvent processes data events received via WebSocket
func (s *Service) handleWSEvent(ctx context.Context, event controlplane.Event) {
	switch event.Type {
	case controlplane.EventSyncConfig:
		if event.Config == nil {
			return
		}
		newConfigHash := computeConfigHash(event.Config)
		if newConfigHash == s.lastConfigHash {
			return
		}
		if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), event.Config, s.cert.TLSCert()); err != nil {
			nlog.Core().Warn("ws config validation failed, ignoring update", "error", err)
			return
		}
		s.stateEpoch++
		// Initialize nodeLog on first config
		if s.nodeLog == nil {
			s.nodeLog = nlog.ForNode(event.Config.Protocol, event.Config.ServerPort)
		}
		s.nodeLog.Info(fmt.Sprintf("config updated, %d users", len(event.Users)))
		s.applyRemoteOverrides(ctx, event.Config)
		// Commit lastConfig/lastConfigHash only once the kernel runs
		// the new config; on failure the old hash stays, so the
		// config is not silently swallowed (see configSyncPending).
		if s.applyChanges(ctx, event.Config) {
			s.metricsMu.Lock()
			s.lastConfig = event.Config
			s.metricsMu.Unlock()
			s.lastConfigHash = newConfigHash
			s.configSyncPending = false
		} else {
			nlog.Core().Warn("ws config apply failed, will retry via re-pull")
			s.configSyncPending = true
			s.pendingKernelSync = true
		}

	case controlplane.EventSyncUsers:
		if event.Users == nil {
			return
		}
		newHash := computeUserHash(event.Users)
		if newHash == s.lastUserHash {
			// Identity unchanged, but near-quota hints may have
			// flipped (they are excluded from the hash on purpose,
			// so a flip never churns the kernel). Apply them so
			// the report cadence still adapts.
			s.patchNearQuotaHints(event.Users)
			return
		}
		s.stateEpoch++
		if s.nodeLog != nil {
			s.nodeLog.Info(fmt.Sprintf("users updated, %d users", len(event.Users)))
		}
		s.applyUserUpdate(ctx, event.Users, newHash)

	case controlplane.EventSyncUserDelta:
		if len(event.DeltaUsers) == 0 {
			return
		}
		s.stateEpoch++
		if s.nodeLog != nil {
			s.nodeLog.Info(fmt.Sprintf("users delta: %s, %d users", event.DeltaAction, len(event.DeltaUsers)))
		}
		s.applyUserDelta(ctx, event.DeltaAction, event.DeltaUsers)

	case controlplane.EventSyncDevices:
		// Sync global device state
		if event.DeviceUsers != nil {
			s.kernel.UpdateGlobalDevices(event.DeviceUsers)
		}

	default:
		nlog.Core().Debug(fmt.Sprintf("unknown ws event: %v", event.Type))
	}
}

// pullViaAPIAsync fetches config/users from the panel API in a background
// goroutine and sends the result to pullResults for the main goroutine to apply.
//
// Every exit path that does not deliver a result also clears
// wsResyncPending: the flag means "a resync pull is owed or in flight",
// and leaving it set after a skipped or failed pull would silently
// disable all future requestWSResync calls (they no-op on the CAS)
// while WS stays connected and no poll ticker runs.
func (s *Service) pullViaAPIAsync(ctx context.Context) {
	if !s.source.SupportsPolling() {
		s.wsResyncPending.Store(false)
		return
	}
	if !s.pullActive.CompareAndSwap(false, true) {
		// A pull is already in flight and is fetching fresh state,
		// which is all a resync asks for, so the request is absorbed
		// by it. The flag must still be cleared here, not left to the
		// in-flight pull: that pull may already have passed its own
		// flag-clearing point (its error path stores the flag before
		// the deferred pullActive release runs), in which case a flag
		// set by this call would never be cleared by anyone.
		nlog.Core().Debug("pull already in progress, skipping")
		s.wsResyncPending.Store(false)
		return
	}
	if s.pullBackoff.shouldSkip() {
		nlog.Core().Debug("skipping pull due to backoff")
		s.pullActive.Store(false)
		s.wsResyncPending.Store(false)
		return
	}

	currentConfigHash := s.lastConfigHash
	certChanged := s.cert.CertRenewed()
	epoch := s.stateEpoch

	go func() {
		defer s.pullActive.Store(false)
		snapshot, err := s.source.Poll(ctx)
		if err != nil {
			nlog.Core().Error("poll control plane failed", "error", err)
			s.pullBackoff.onFailure()
			s.wsResyncPending.Store(false)
			return
		}
		s.pullBackoff.onSuccess()

		result := pullResult{certChanged: certChanged, epoch: epoch}
		if snapshot.Config != nil {
			result.config = snapshot.Config
			result.configHash = computeConfigHash(snapshot.Config)
			if result.configHash == currentConfigHash && !certChanged {
				result.config = nil
			}
		}
		if snapshot.Users != nil {
			result.users = snapshot.Users
			result.userHash = computeUserHash(snapshot.Users)
		}

		select {
		case s.pullResults <- result:
		case <-ctx.Done():
			// The result will never be applied; settle the flag so a
			// resync is not recorded as in flight forever.
			s.wsResyncPending.Store(false)
		}
	}()
}

// applyPullResult processes the result of an async pullViaAPI on the main goroutine.
func (s *Service) applyPullResult(ctx context.Context, result pullResult) {
	s.wsResyncPending.Store(false)

	// Epoch guard: if a WS event applied users/config while this pull
	// was in flight, the snapshot may predate that state even though
	// its hashes merely "differ" from the current ones. Applying it
	// would roll the service back with no later correction (polling
	// is skipped while WS is connected). Discard it and fetch a
	// fresh snapshot instead. A cert renewal captured by the
	// discarded pull is still honored: CertRenewed is consume-on-read,
	// so the fresh pull would not see it again — restart the kernel
	// with the committed config and the new TLS material now.
	if result.epoch != s.stateEpoch {
		nlog.Core().Info("discarding stale pull result (state advanced during fetch), scheduling fresh pull",
			"pull_epoch", result.epoch, "state_epoch", s.stateEpoch)
		if result.certChanged && s.lastConfig != nil {
			s.applyChanges(ctx, s.lastConfig)
		}
		s.pullViaAPIAsync(ctx)
		return
	}
	s.stateEpoch++

	configChanged := false

	if result.certChanged {
		nlog.Core().Info("certificate renewed, kernel restart needed")
		configChanged = true
	}

	// The pulled config is only a candidate until the kernel accepts
	// it: lastConfig/lastConfigHash are committed after a successful
	// apply, so a failed apply keeps the old hash and the config
	// stays visibly "changed" for the retry pull (see
	// configSyncPending). panelInSync records that the fetch itself
	// found no config change (unchanged hash / 304), as opposed to a
	// config that was fetched but dropped by validation below.
	panelInSync := result.config == nil
	var candidate *model.NodeSpec
	var candidateHash string
	if result.config != nil {
		if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), result.config, s.cert.TLSCert()); err != nil {
			nlog.Core().Warn("runtime config validation failed", "error", err)
			result.config = nil
		} else {
			configChanged = true
			candidate = result.config
			candidateHash = result.configHash
			// Initialize or update node logger
			if s.nodeLog == nil {
				s.nodeLog = nlog.ForNode(result.config.Protocol, result.config.ServerPort)
			}
			s.nodeLog.Info(fmt.Sprintf("config updated, %d users", len(s.lastUsers)))
			if s.applyRemoteOverrides(ctx, result.config) {
				configChanged = true
			}
		}
	}

	if result.users != nil {
		usersChanged := result.userHash != s.lastUserHash

		if !usersChanged {
			// Hint-only flip on an unchanged user set: apply the
			// hints (see patchNearQuotaHints). A changed set goes
			// through prepareUserState below, which refreshes them.
			s.patchNearQuotaHints(result.users)
		} else if !configChanged {
			s.applyUserUpdate(ctx, result.users, result.userHash)
		} else if usersChanged {
			s.updateUserState(result.users)
		}
	}

	if configChanged {
		target := s.lastConfig
		if candidate != nil {
			target = candidate
		}
		if s.applyChanges(ctx, target) {
			if candidate != nil {
				s.metricsMu.Lock()
				s.lastConfig = candidate
				s.metricsMu.Unlock()
				s.lastConfigHash = candidateHash
			}
			s.configSyncPending = false
		} else {
			// Keep the old config/hash: the kernel does not run the
			// candidate, and the hash gate must not be allowed to
			// swallow it. The track tick re-pulls while the flag is
			// set; user state that already landed is reconciled via
			// pendingKernelSync.
			nlog.Core().Warn("config apply failed, will retry via re-pull")
			s.configSyncPending = true
			s.pendingKernelSync = true
		}
	} else if panelInSync {
		// The pull confirms the panel config matches lastConfigHash:
		// any pending config retry has been overtaken and is moot.
		s.configSyncPending = false
	}
}

// ─── User state helpers ─────────────────────────────────────────────────────

func (s *Service) updateUserState(users []model.UserSpec) {
	if users == nil {
		users = []model.UserSpec{}
	}
	_, _ = s.prepareUserState(users)
}

func (s *Service) prepareUserState(users []model.UserSpec) (prevUsers []model.UserSpec, prevHash string) {
	if users == nil {
		users = []model.UserSpec{}
	}

	s.metricsMu.RLock()
	prevUsers = append([]model.UserSpec(nil), s.lastUsers...)
	s.metricsMu.RUnlock()
	prevHash = s.lastUserHash

	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()

	s.metricsMu.Lock()
	s.lastUsers = append([]model.UserSpec(nil), users...)
	s.metricsMu.Unlock()
	s.lastUserHash = computeUserHash(users)
	s.refreshNearQuota(users)
	return prevUsers, prevHash
}

func (s *Service) restoreUserState(users []model.UserSpec, hash string) {
	if users == nil {
		users = []model.UserSpec{}
	}
	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()
	s.metricsMu.Lock()
	s.lastUsers = append([]model.UserSpec(nil), users...)
	s.metricsMu.Unlock()
	s.lastUserHash = hash
	s.refreshNearQuota(users)
}

// startKernel starts (or restarts) the kernel with the given config/users and
// records the successfully applied state. Returns false on error.
func (s *Service) startKernel(nc *model.NodeSpec, users []model.UserSpec) bool {
	if err := s.kernel.Start(nc, users, s.cert.TLSCert()); err != nil {
		nlog.Core().Error("failed to start kernel", "error", err)
		return false
	}
	// A fresh kernel is built from the full current state, so any
	// pending full sync is satisfied.
	s.pendingKernelSync = false

	s.appliedState.Config = nc
	s.appliedState.Users = users
	s.appliedState.TLS = s.cert.TLSCert()

	// Initialize node logger on first successful start
	if s.nodeLog == nil {
		s.nodeLog = nlog.ForNode(nc.Protocol, nc.ServerPort)
	}
	s.speedTracker.SetLogCallback(func(msg string) {
		fullMsg := fmt.Sprintf("speedtracker: %s limited_users=%d", msg, s.speedTracker.LimitedUserCount())
		s.nodeLog.Info(fullMsg)
	})
	s.nodeLog.Info(fmt.Sprintf("started, %d users", len(users)))
	return true
}

// ensureRunning starts the kernel if it is not running and there are users +
// config available. Returns true if the kernel is running afterwards.
func (s *Service) ensureRunning() bool {
	if s.kernel.IsRunning() {
		return true
	}
	if len(s.lastUsers) > 0 && s.lastConfig != nil {
		return s.startKernel(s.lastConfig, s.lastUsers)
	}
	return false
}

// ─── User update entry points ───────────────────────────────────────────────

// recordRemovedUsers records tombstones for removed users so the
// trackAndEnforce safety net can still kill their surviving connections.
// It never touches the kernel, so it is safe (and required) even when
// the kernel is stopped: a removal event must not be lost just because
// there is no running kernel to close connections on yet.
func (s *Service) recordRemovedUsers(removed []model.UserSpec) {
	if len(removed) == 0 {
		return
	}
	if s.removedUserUUIDs == nil {
		s.removedUserUUIDs = make(map[int]string)
	}
	for _, u := range removed {
		if u.UUID != "" {
			s.removedUserUUIDs[u.ID] = u.UUID
		}
	}
}

// closeRemovedUsers terminates the live connections of users that are no
// longer in the user set, and records their UUIDs for the trackAndEnforce
// safety net. Removing a user from the kernel only blocks NEW connections;
// without this step, existing connections of a removed (e.g. out-of-quota)
// user would keep running indefinitely.
func (s *Service) closeRemovedUsers(ctx context.Context, removed []model.UserSpec) {
	if len(removed) == 0 {
		return
	}
	s.recordRemovedUsers(removed)
	for _, u := range removed {
		if err := s.kernel.CloseUserConnections(ctx, u.UUID); err != nil {
			nlog.Core().Warn(fmt.Sprintf("CloseUserConnections failed for user %d: %v", u.ID, err))
		}
	}
}

// applyUserUpdate replaces the full user set and hot-swaps the kernel.
// Called from WS sync.users and REST polling.
//
// Service state always lands first: a stopped kernel must not cause the
// update to be dropped. If the kernel is stopped, the new state is kept,
// tombstones for removed users are recorded, and either the kernel is
// started from the new state right away (ensureRunning) or
// pendingKernelSync is set so the next start / track-tick full sync
// builds the kernel from the new state instead of the old one.
func (s *Service) applyUserUpdate(ctx context.Context, users []model.UserSpec, newHash string) {
	prevUsers, prevHash := s.prepareUserState(users)
	_, removedUsers := kernel.UserDiff(prevUsers, users)

	if !s.kernel.IsRunning() {
		s.recordRemovedUsers(removedUsers)
		if s.ensureRunning() {
			// Fresh kernel built from the already-landed new state.
			if newHash != "" {
				s.lastUserHash = newHash
			}
			return
		}
		s.pendingKernelSync = true
		if newHash != "" {
			s.lastUserHash = newHash
		}
		return
	}

	added, removed, err := s.kernel.UpdateUsers(users)
	if err != nil {
		nlog.Core().Warn(fmt.Sprintf("UpdateUsers failed, restarting kernel: %v", err))
		if !s.startKernel(s.lastConfig, users) {
			s.restoreUserState(prevUsers, prevHash)
			// Kernel state is now unknown (UpdateUsers failed and
			// the restart failed): mark a full sync so the next
			// track tick retries UpdateUsers with the restored set
			// instead of assuming the kernel matches the service.
			s.pendingKernelSync = true
			return
		}
		// Kernel restarted with the new user set: the removed users are
		// genuinely gone, so their connections must still be closed.
		s.closeRemovedUsers(ctx, removedUsers)
		return
	}
	s.closeRemovedUsers(ctx, removedUsers)
	s.pendingKernelSync = false
	if newHash != "" {
		s.lastUserHash = newHash
	}
	if s.nodeLog != nil && (added > 0 || removed > 0) {
		s.nodeLog.Info(fmt.Sprintf("users updated: +%d -%d", added, removed))
	}
}

// applyUserDelta applies an incremental user change (add or remove) directly
// via the kernel's atomic user API.
//
// Like applyUserUpdate, service state always lands first: a stopped
// kernel must not cause the delta to be dropped. If the kernel is
// stopped, the new state (and, for removals, the tombstones) is kept,
// and either the kernel is started from the new state right away or
// pendingKernelSync is set for the next full sync.
func (s *Service) applyUserDelta(ctx context.Context, action string, deltaUsers []model.UserSpec) {
	switch action {
	case "add":
		// Defensive check for empty or nil deltaUsers
		if deltaUsers == nil || len(deltaUsers) == 0 {
			return
		}
		merged := mergeUsers(s.lastUsers, deltaUsers)

		// UUID-change detection against the pre-delta set: a delta
		// that reuses an ID with a new UUID must evict the old
		// identity from the kernel, or the replaced user keeps
		// using the old identity.
		var uuidChangedOld []model.UserSpec
		for _, delta := range deltaUsers {
			for _, old := range s.lastUsers {
				if old.ID == delta.ID && old.UUID != delta.UUID {
					uuidChangedOld = append(uuidChangedOld, old)
					break
				}
			}
		}

		prevUsers, prevHash := s.prepareUserState(merged)
		// Tombstones for the old identities land even if the kernel
		// is stopped or the removal below fails.
		s.recordRemovedUsers(uuidChangedOld)

		if !s.kernel.IsRunning() {
			if s.ensureRunning() {
				// Fresh kernel built from the already-landed merged state.
				return
			}
			s.pendingKernelSync = true
			return
		}

		for _, old := range uuidChangedOld {
			if _, err := s.kernel.RemoveUsers([]model.UserSpec{old}); err != nil {
				// Never silently drop this: a failed removal leaves
				// the old identity usable in the kernel while the
				// service already serves the new one. Log it, kill
				// the old identity's connections, and mark a full
				// sync — the track tick's UpdateUsers(merged) is a
				// full-set replace that evicts the stale entry.
				nlog.Core().Warn(fmt.Sprintf("RemoveUsers failed for replaced user %d (old UUID %s): %v", old.ID, old.UUID, err))
				s.pendingKernelSync = true
			}
			// The old UUID's connections must die too, or the
			// replaced user keeps using the old identity.
			s.closeRemovedUsers(ctx, []model.UserSpec{old})
		}

		added, err := s.kernel.AddUsers(deltaUsers)
		if err != nil {
			nlog.Core().Warn(fmt.Sprintf("AddUsers failed: %v, falling back to UpdateUsers", err))
			if _, _, err := s.kernel.UpdateUsers(merged); err != nil {
				nlog.Core().Error(fmt.Sprintf("UpdateUsers fallback failed: %v", err))
				// Dual failure: the kernel's user set is now
				// unknown (AddUsers may have partially applied),
				// so keeping the merged service state would let
				// the service believe users exist that the kernel
				// does not have. Chosen strategy: roll BOTH sides
				// back to the pre-delta set — best-effort kernel
				// restore via a full UpdateUsers(prevUsers), then
				// service restore — and if the kernel restore also
				// fails, mark pendingKernelSync so the next track
				// tick retries a full UpdateUsers with the restored
				// set. Connections of partially added users are
				// closed, since from the service's view those users
				// no longer exist.
				if _, _, restoreErr := s.kernel.UpdateUsers(prevUsers); restoreErr != nil {
					nlog.Core().Warn(fmt.Sprintf("kernel rollback to pre-delta users failed: %v, marking pending full sync", restoreErr))
					s.pendingKernelSync = true
				}
				s.restoreUserState(prevUsers, prevHash)
				s.closeRemovedUsers(ctx, usersNotInPrevPairs(prevUsers, merged))
				return
			}
			// Full-set fallback succeeded: it reconciles any stale
			// entry left by the failed old-UUID removal above.
			s.pendingKernelSync = false
		}
		if s.nodeLog != nil && added > 0 {
			s.nodeLog.Info(fmt.Sprintf("users added: +%d", added))
		}

	case "remove":
		// Defensive check for empty or nil deltaUsers
		if deltaUsers == nil || len(deltaUsers) == 0 {
			return
		}
		filtered := subtractUsers(s.lastUsers, deltaUsers)

		prevUsers, prevHash := s.prepareUserState(filtered)
		// RemoveUsers only blocks new connections; kill the removed
		// users' existing connections, in both the direct and fallback
		// paths (filtered is the authoritative new set in both).
		// Panel delta payloads carry only the user ID (see
		// CheckTrafficExceeded / notifyUserChanged: users are
		// [{'id': id}]), so deltaUsers usually has an empty UUID.
		// Closing by that empty UUID would be a silent no-op in both
		// kernels, and the trackAndEnforce safety net would also skip
		// the user because no tombstone was recorded. Resolve the
		// UUIDs from the pre-delta user set (prevUsers) first.
		removedWithUUID := make([]model.UserSpec, 0, len(deltaUsers))
		for _, d := range deltaUsers {
			u := d
			if u.UUID == "" {
				for _, old := range prevUsers {
					if old.ID == d.ID {
						u.UUID = old.UUID
						break
					}
				}
			}
			removedWithUUID = append(removedWithUUID, u)
		}
		// Tombstones land even when the kernel is stopped: a removal
		// must never be lost because there was no running kernel.
		s.recordRemovedUsers(removedWithUUID)

		if !s.kernel.IsRunning() {
			if s.ensureRunning() {
				// Fresh kernel built from the already-landed filtered state.
				return
			}
			s.pendingKernelSync = true
			return
		}

		removed, err := s.kernel.RemoveUsers(deltaUsers)
		if err != nil {
			nlog.Core().Warn(fmt.Sprintf("RemoveUsers failed: %v, falling back to UpdateUsers", err))
			if _, _, err := s.kernel.UpdateUsers(filtered); err != nil {
				nlog.Core().Error(fmt.Sprintf("UpdateUsers fallback failed: %v", err))
				// Same dual-failure rule as the add path: try to
				// roll the kernel back to the pre-delta set, and
				// mark a pending full sync if that also fails.
				if _, _, restoreErr := s.kernel.UpdateUsers(prevUsers); restoreErr != nil {
					nlog.Core().Warn(fmt.Sprintf("kernel rollback to pre-delta users failed: %v, marking pending full sync", restoreErr))
					s.pendingKernelSync = true
				}
				s.restoreUserState(prevUsers, prevHash)
				return
			}
			s.pendingKernelSync = false
		}
		s.closeRemovedUsers(ctx, removedWithUUID)
		if s.nodeLog != nil && removed > 0 {
			s.nodeLog.Info(fmt.Sprintf("users removed: -%d", removed))
		}

	default:
		nlog.Core().Warn(fmt.Sprintf("unknown user delta action: %s", action))
	}
}

// usersNotInPrevPairs returns the users in set whose (ID, UUID) pair does
// not appear in base. Compared by pair, not ID alone, so a UUID-change
// delta (same ID, new UUID) is included — its new identity must die on
// rollback — while a re-sent unchanged user is not, so its legitimate
// live connections are never closed by mistake.
func usersNotInPrevPairs(base, set []model.UserSpec) []model.UserSpec {
	inBase := make(map[int]map[string]struct{}, len(base))
	for _, u := range base {
		if inBase[u.ID] == nil {
			inBase[u.ID] = make(map[string]struct{})
		}
		inBase[u.ID][u.UUID] = struct{}{}
	}
	var out []model.UserSpec
	for _, u := range set {
		if uuids, ok := inBase[u.ID]; !ok {
			out = append(out, u)
		} else if _, ok := uuids[u.UUID]; !ok {
			out = append(out, u)
		}
	}
	return out
}

// mergeUsers overlays deltaUsers onto base (keyed by ID). New users are
// appended, existing users have their properties overwritten.
func mergeUsers(base, delta []model.UserSpec) []model.UserSpec {
	// Handle nil slices
	if base == nil {
		base = []model.UserSpec{}
	}
	if delta == nil {
		return base
	}

	m := make(map[int]model.UserSpec, len(base))
	for _, u := range base {
		m[u.ID] = u
	}
	for _, u := range delta {
		m[u.ID] = u
	}
	out := make([]model.UserSpec, 0, len(m))
	for _, u := range m {
		out = append(out, u)
	}
	return out
}

// subtractUsers returns base with all users in delta removed.
func subtractUsers(base, delta []model.UserSpec) []model.UserSpec {
	if base == nil {
		return nil
	}
	if delta == nil || len(delta) == 0 {
		return base
	}
	removeSet := make(map[int]struct{}, len(delta))
	for _, u := range delta {
		removeSet[u.ID] = struct{}{}
	}
	out := make([]model.UserSpec, 0, len(base))
	for _, u := range base {
		if _, ok := removeSet[u.ID]; !ok {
			out = append(out, u)
		}
	}
	return out
}

// applyChanges applies the candidate config nc (with the current
// service user set) to the kernel. User-only changes are handled by
// applyUserUpdate/applyUserDelta directly via the atomic user API.
//
// It reports whether the kernel now runs nc (or there is nothing to
// run). Callers commit nc into lastConfig/lastConfigHash only on a
// true result: previously the commit happened before the apply and a
// Reload + fallback Start double failure left the new hash recorded
// while the kernel kept the old config, so no later poll or push
// would ever retry it.
func (s *Service) applyChanges(ctx context.Context, nc *model.NodeSpec) bool {
	if nc == nil || len(s.lastUsers) == 0 {
		if len(s.lastUsers) == 0 {
			s.kernel.Stop()
			s.appliedState.Users = nil
		}
		// Nothing to run (no config, or no users to serve yet): not
		// a failure. The config is committed by the caller and takes
		// effect when the kernel starts with the first user set.
		return true
	}

	// Delegate to kernel.Reload. The kernel implementation decides
	// whether to hot-swap users, reconstruct inbounds, or restart itself.
	if s.kernel.IsRunning() {
		if err := s.kernel.Reload(nc, s.lastUsers, s.cert.TLSCert()); err != nil {
			nlog.Core().Warn(fmt.Sprintf("reload failed, restarting: %v", err))
			return s.startKernel(nc, s.lastUsers)
		}
		s.appliedState.Config = nc
		s.appliedState.Users = s.lastUsers
		s.appliedState.TLS = s.cert.TLSCert()
		// Reload pushes the full config + user set, so any
		// pending full sync is satisfied as well.
		s.pendingKernelSync = false
		if s.nodeLog != nil {
			s.nodeLog.Info(fmt.Sprintf("config updated, %d users", len(s.lastUsers)))
		}
		return true
	}
	return s.startKernel(nc, s.lastUsers)
}

func (s *Service) trackAndEnforce(ctx context.Context) {
	// Certificate freshness, independent of the panel transport.
	// CertRenewed is otherwise only consumed by the REST pull path,
	// which the main loop skips while WS is connected, so a renewed
	// certificate would sit in memory unused until the next WS
	// disruption. File-mode material has the same gap (no watcher).
	// Checking here, on the main loop's track tick (10s default),
	// closes both gaps. The applied-TLS comparison guards against a
	// stale flag (e.g. a Reconfigure restart already applied the new
	// certificate) causing a second, needless kernel reload.
	certUpdated := false
	if s.cert != nil {
		if s.cert.CertRenewed() {
			certUpdated = true
		}
		if s.cert.CheckFileChanged() {
			certUpdated = true
		}
	}
	if certUpdated && s.kernel.IsRunning() {
		s.metricsMu.RLock()
		cfg, users := s.lastConfig, s.lastUsers
		s.metricsMu.RUnlock()
		if cfg != nil && len(users) > 0 {
			newTLS := s.cert.TLSCert()
			if !bytes.Equal(newTLS.CertPEM, s.appliedState.TLS.CertPEM) ||
				!bytes.Equal(newTLS.KeyPEM, s.appliedState.TLS.KeyPEM) {
				nlog.Core().Info("certificate changed, reloading kernel with new material")
				if err := s.kernel.Reload(cfg, users, newTLS); err != nil {
					nlog.Core().Warn(fmt.Sprintf("cert reload failed, restarting: %v", err))
					s.startKernel(cfg, users)
				} else {
					s.appliedState.TLS = newTLS
				}
			}
		}
	}

	// Retry a failed config apply: lastConfigHash still holds the
	// previous config, so a re-pull sees the panel config as changed
	// and applyPullResult applies it again. The flag is deliberately
	// not cleared here — applyPullResult clears it once the config
	// lands (or turns out to be back in sync), and a backoff-skipped
	// pull simply defers the retry to the next tick.
	if s.configSyncPending {
		s.pullViaAPIAsync(ctx)
	}

	if !s.kernel.IsRunning() {
		// A pending full sync whose kernel is stopped can only be
		// reconciled by starting the kernel from the landed state;
		// returning here unconditionally (as before) meant an update
		// that arrived during a kernel outage and failed its first
		// start attempt was never retried by any timer.
		if s.pendingKernelSync {
			s.ensureRunning()
		}
		if !s.kernel.IsRunning() {
			return
		}
	}

	// Reconcile a pending full sync: service state landed while the
	// kernel was stopped or a kernel operation failed, so push the
	// full current user set into the kernel now. A failed attempt
	// keeps the flag, so the next track tick retries; it never
	// blocks traffic reporting below.
	if s.pendingKernelSync {
		if _, _, err := s.kernel.UpdateUsers(s.lastUsers); err != nil {
			nlog.Core().Debug("pending kernel sync failed, will retry on next track tick", "error", err)
		} else {
			s.pendingKernelSync = false
			nlog.Core().Info("pending kernel sync reconciled")
		}
	}

	traffic, aliveIPs, connCount, err := s.kernel.GetUserTraffic(ctx)
	if err != nil {
		nlog.Core().Debug("get user traffic failed", "error", err)
		return
	}

	s.tracker.Process(traffic, aliveIPs, connCount)

	// Safety net: if a connection still belongs to a user who is no longer
	// in lastUsers (e.g. a removal event was lost, or a kernel failed to
	// kill a connection on removal), kill it now. Without this, a removed
	// user whose connection survived removal would keep using traffic
	// forever. Users still in lastUsers are untouched.
	if len(aliveIPs) > 0 {
		s.metricsMu.RLock()
		current := make(map[int]struct{}, len(s.lastUsers))
		for _, u := range s.lastUsers {
			current[u.ID] = struct{}{}
		}
		s.metricsMu.RUnlock()
		for uid, ips := range aliveIPs {
			if len(ips) == 0 {
				continue
			}
			if _, ok := current[uid]; ok {
				continue
			}
			uuid, ok := s.removedUserUUIDs[uid]
			if !ok || uuid == "" {
				// Unknown stray user (not removed through this service):
				// we cannot resolve a UUID to close by, so log and skip
				// rather than guessing.
				nlog.Core().Debug(fmt.Sprintf("trackAndEnforce: stray connection for unknown removed user %d, cannot close without UUID", uid))
				continue
			}
			if err := s.kernel.CloseUserConnections(ctx, uuid); err != nil {
				nlog.Core().Warn(fmt.Sprintf("trackAndEnforce: CloseUserConnections failed for removed user %d: %v", uid, err))
			}
		}
	}
	// Prune tombstones for users with no alive IPs and no traffic left,
	// so the map does not grow unboundedly with churned users. This
	// must run unconditionally, not only when aliveIPs is non-empty:
	// wrapped in the len(aliveIPs) > 0 guard above, a tick with zero
	// online users never pruned anything, so tombstones accumulated
	// forever exactly when nobody was online.
	for uid := range s.removedUserUUIDs {
		if _, alive := aliveIPs[uid]; alive {
			continue
		}
		if _, hasTraffic := traffic[uid]; hasTraffic {
			continue
		}
		delete(s.removedUserUUIDs, uid)
	}

	// Only log stats if there's actual traffic or connections
	if connCount > 0 || len(traffic) > 0 {
		if s.nodeLog != nil {
			s.nodeLog.Debug(fmt.Sprintf("tracker: %d conns, %d users online", connCount, len(traffic)))
		} else {
			nlog.TrackerStats(connCount, len(traffic))
		}
	}
}

// fastReportInterval is the traffic-report cadence while any user
// on the node is near quota. It is a fixed floor as well as the
// fast cadence: adaptive reporting never reports more often than
// this, so a panel hinting every user near quota (or flapping the
// hint) caps at one report per fastReportInterval per node — the
// same order as a push_interval=10 configuration, which the node
// already supports. The pre-existing single-flight push and
// failure backoff in pushReportAsync apply unchanged on top.
const fastReportInterval = 10 * time.Second

// baseReportInterval is the normal (non-adaptive) report cadence:
// the push interval with the historical 5s floor.
func (s *Service) baseReportInterval() time.Duration {
	if s.pushInterval < 5 {
		return 5 * time.Second
	}
	return time.Duration(s.pushInterval) * time.Second
}

// adaptiveReportEnabled reports whether near-quota adaptive
// reporting is allowed by config (default enabled; see
// config.NodeConfig.DisableAdaptiveReport).
func (s *Service) adaptiveReportEnabled() bool {
	return s.cfg == nil || !s.cfg.Node.DisableAdaptiveReport
}

// desiredReportInterval selects the current report cadence: the
// fast interval while adaptive reporting is enabled, at least one
// user is near quota, and the base interval is slower than the fast
// interval (a base already at or below 10s is never slowed down).
// In every other case — no hint, hint absent/unparseable (resolved
// to not-near at parse time), or the feature disabled — it is
// exactly the pre-existing fixed push interval.
func (s *Service) desiredReportInterval() time.Duration {
	base := s.baseReportInterval()
	if base <= fastReportInterval || !s.adaptiveReportEnabled() || !s.anyNearQuota.Load() {
		return base
	}
	return fastReportInterval
}

// reportDelay is the wait until the next report after an interval
// switch: anchored at the last report attempt, so the next report
// lands at lastReportAt+interval, or immediately if that deadline
// already passed (entering fast mode late in a base cycle). The
// resulting fire time is never earlier than lastReportAt+interval,
// which is what bounds report frequency under hint flapping.
func reportDelay(lastReportAt time.Time, interval time.Duration, now time.Time) time.Duration {
	delay := lastReportAt.Add(interval).Sub(now)
	if delay < 0 {
		return 0
	}
	return delay
}

// refreshNearQuota recomputes the near-quota set from a full user
// set that has just landed as service state. Main-loop goroutine
// only. Called from prepareUserState/restoreUserState so the hint
// state always matches lastUsers, including rollbacks.
func (s *Service) refreshNearQuota(users []model.UserSpec) {
	if s.nearQuotaUsers == nil {
		s.nearQuotaUsers = make(map[int]bool)
	} else {
		clear(s.nearQuotaUsers)
	}
	for _, u := range users {
		if u.NearQuota {
			s.nearQuotaUsers[u.ID] = true
		}
	}
	s.nearQuotaCount.Store(int64(len(s.nearQuotaUsers)))
	s.anyNearQuota.Store(len(s.nearQuotaUsers) > 0)
}

// patchNearQuotaHints applies hint-only changes from a full user
// sync whose identity hash matched the current set (so the sync is
// otherwise a no-op and never reaches prepareUserState). Without
// this, a panel flipping near_quota on an otherwise unchanged user
// list would be swallowed by the hash gate and fast reporting would
// never engage — or never disengage. lastUsers entries are patched
// too, so a later delta merge built from lastUsers cannot resurrect
// a stale hint. Main-loop goroutine only.
func (s *Service) patchNearQuotaHints(users []model.UserSpec) {
	hints := make(map[int]bool, len(users))
	for _, u := range users {
		hints[u.ID] = u.NearQuota
	}
	// Copy-on-write: the previous lastUsers backing array may be
	// retained by the kernel or appliedState, and mutating its
	// elements would race kernel goroutines reading user fields.
	s.metricsMu.Lock()
	current := append([]model.UserSpec(nil), s.lastUsers...)
	for i := range current {
		if hint, ok := hints[current[i].ID]; ok {
			current[i].NearQuota = hint
		}
	}
	s.lastUsers = current
	s.metricsMu.Unlock()
	s.refreshNearQuota(current)
}

// newReportID returns a random UUID (v4) identifying one flushed batch
// of traffic deltas.
func newReportID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is effectively unreachable; fall back to a
		// time-based ID rather than sending no ID at all.
		return fmt.Sprintf("report-%d", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10xx
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// reportBatchID returns the ID for the batch being flushed: the pending
// ID if a previous batch is still in the retry cycle (its deltas were
// restored after a failed send and are part of this flush), or a freshly
// minted one for a genuinely new batch.
func (s *Service) reportBatchID() string {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	if s.pendingReportID == "" {
		s.pendingReportID = newReportID()
	}
	return s.pendingReportID
}

// aliveForceResendInterval bounds how long an unchanged alive-IP
// snapshot may go unreported. The panel only counts device rows
// refreshed within its 300s online window, so a stable connection
// (same users, same IPs) whose snapshot is hash-skipped forever
// would age out panel-side and read as offline — dashboard online
// users/devices drop to zero and the device limit stops counting —
// even though traffic keeps flowing. Force a re-send at least this
// often on both report paths (WS device report and REST report);
// 120s leaves ample margin inside the panel's 300s window.
const aliveForceResendInterval = 120 * time.Second

// aliveSnapshotDue reports whether the snapshot with the given hash
// must be (re)sent: it changed since the last confirmed send, was
// never sent (zero lastSentAt), or the last confirmed send is at
// least aliveForceResendInterval old.
func aliveSnapshotDue(hash, lastHash string, lastSentAt, now time.Time) bool {
	if hash != lastHash || lastSentAt.IsZero() {
		return true
	}
	return now.Sub(lastSentAt) >= aliveForceResendInterval
}

// confirmReportSent records a successful report: the batch ID is
// retired (the next flush mints a new one) and aliveHash becomes the
// REST consumer's last-sent alive-IP snapshot hash.
func (s *Service) confirmReportSent(id, aliveHash string, aliveSent bool) {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	if s.pendingReportID == id {
		s.pendingReportID = ""
	}
	s.restAliveHash = aliveHash
	if aliveSent {
		s.restAliveSentAt = time.Now()
	}
}

// restSentAlive returns the alive-IP snapshot hash last confirmed
// sent in a REST report and when that send was confirmed.
func (s *Service) restSentAlive() (string, time.Time) {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()
	return s.restAliveHash, s.restAliveSentAt
}

// pushReportAsync sends the report in a background goroutine so the select
// loop is never blocked by slow HTTP. Only one push runs at a time.
func (s *Service) pushReportAsync() {
	if !s.sink.SupportsReporting() {
		return
	}
	if !s.pushActive.CompareAndSwap(false, true) {
		nlog.Core().Debug("push already in progress, skipping")
		return
	}
	if s.pushBackoff.shouldSkip() {
		nlog.Core().Debug("skipping report due to backoff")
		s.pushActive.Store(false)
		return
	}

	traffic := s.tracker.FlushTraffic()
	// Alive IPs are a snapshot, not deltas: peek without consuming and
	// include them when they changed since the last REST report this
	// service confirmed, or when the last confirmed snapshot is at
	// least aliveForceResendInterval old (panel device rows expire
	// after 300s without a refresh). On failure nothing is restored
	// and the hash/time are not advanced, so the next cycle re-sends.
	aliveIPs, aliveHash := s.tracker.PeekAliveIPs()
	lastHash, lastSentAt := s.restSentAlive()
	aliveSent := aliveSnapshotDue(aliveHash, lastHash, lastSentAt, time.Now())
	if !aliveSent {
		aliveIPs = nil
	}
	reportID := s.reportBatchID()
	online := s.tracker.CurrentOnline()
	status := monitor.Collect()
	metrics := s.buildMetrics(status)
	metrics["kernel_status"] = s.kernel.IsRunning()

	go func() {
		defer s.pushActive.Store(false)
		if err := s.sink.Report(controlplane.ReportPayload{Traffic: traffic, Alive: aliveIPs, Online: online, CPU: status.CPU, Mem: [2]uint64{status.MemTotal, status.MemUsed}, Swap: [2]uint64{status.SwapTotal, status.SwapUsed}, Disk: [2]uint64{status.DiskTotal, status.DiskUsed}, Metrics: metrics, ReportID: reportID}); err != nil {
			nlog.Core().Warn("failed to push report", "error", err)
			if len(traffic) > 0 {
				s.tracker.RestoreTraffic(traffic)
			}
			// The batch ID stays pending, so the retry that re-sends
			// the restored deltas carries the same report_id.
			s.pushBackoff.onFailure()
			return
		}
		s.confirmReportSent(reportID, aliveHash, aliveSent)
		s.pushBackoff.onSuccess()
		nlog.ReportPushed(len(traffic), len(online))
	}()
}

// pushReportSync is used only during shutdown to ensure final data is sent.
func (s *Service) pushReportSync() {
	if !s.sink.SupportsReporting() {
		return
	}
	// Final harvest: fold the kernel's latest cumulative counters into
	// the tracker first, mirroring the track tick, so traffic accrued
	// since the last tick is part of the final report instead of being
	// lost with the process. The run-loop context is already cancelled
	// at this point, so harvest with a fresh one.
	if s.kernel.IsRunning() {
		if traffic, aliveIPs, connCount, err := s.kernel.GetUserTraffic(context.Background()); err == nil {
			s.tracker.Process(traffic, aliveIPs, connCount)
		} else {
			nlog.Core().Debug("final traffic harvest failed", "error", err)
		}
	}
	traffic := s.tracker.FlushTraffic()
	// Final report always carries the current alive-IP snapshot.
	aliveIPs, aliveHash := s.tracker.PeekAliveIPs()
	reportID := s.reportBatchID()
	online := s.tracker.CurrentOnline()
	status := monitor.Collect()
	metrics := s.buildMetrics(status)
	metrics["kernel_status"] = s.kernel.IsRunning()

	if err := s.sink.Report(controlplane.ReportPayload{Traffic: traffic, Alive: aliveIPs, Online: online, CPU: status.CPU, Mem: [2]uint64{status.MemTotal, status.MemUsed}, Swap: [2]uint64{status.SwapTotal, status.SwapUsed}, Disk: [2]uint64{status.DiskTotal, status.DiskUsed}, Metrics: metrics, ReportID: reportID}); err != nil {
		nlog.Core().Warn("failed to push final report", "error", err)
		return
	}
	s.confirmReportSent(reportID, aliveHash, true)
}

// buildMetrics aggregates node-level metrics to be reported to the panel.
// This includes active connections, per-core CPU, GC stats, API call stats,
// WebSocket status, and limiter hit counts.
func (s *Service) buildMetrics(status monitor.Status) map[string]interface{} {
	s.metricsMu.RLock()
	lastUsers := s.lastUsers
	wsClient := s.wsClient
	s.metricsMu.RUnlock()

	m := make(map[string]interface{})
	online := s.tracker.CurrentOnline()

	m["uptime"] = status.Uptime
	m["goroutines"] = status.Goroutines

	// Active connections (last measured during tracker.Process()).
	m["active_connections"] = s.tracker.ActiveConnections()
	m["total_connections"] = s.tracker.TotalConnections()
	m["active_users"] = len(online)
	m["total_users"] = len(lastUsers)

	// Speed
	m["inbound_speed"] = s.tracker.InboundSpeed()
	m["outbound_speed"] = s.tracker.OutboundSpeed()

	// Per-core CPU usage (if available).
	if len(status.CPUPerCore) > 0 {
		m["cpu_per_core"] = status.CPUPerCore
	}

	m["load"] = map[string]interface{}{
		"load1":  status.Load1,
		"load5":  status.Load5,
		"load15": status.Load15,
	}

	// Speed Limiter metrics
	m["speed_limiter"] = map[string]interface{}{
		"has_limits":    s.speedTracker.HasLimits(),
		"limited_users": s.speedTracker.LimitedUserCount(),
	}

	// GC metrics.
	m["gc"] = map[string]interface{}{
		"num_gc":        status.NumGC,
		"last_pause_ms": status.LastPauseMS,
	}

	// API metrics.
	api := s.source.Metrics()
	m["api"] = map[string]interface{}{
		"success": api.Success,
		"failure": api.Failure,
	}

	// WebSocket status.
	wsEnabled := wsClient != nil
	wsConnected := wsEnabled && wsClient.IsConnected()
	m["ws"] = map[string]interface{}{
		"enabled":   wsEnabled,
		"connected": wsConnected,
	}

	// Adaptive near-quota reporting state (atomics only: buildMetrics
	// also runs on the WS ping goroutine).
	m["adaptive_report"] = map[string]interface{}{
		"enabled":          s.adaptiveReportEnabled(),
		"fast":             s.desiredReportInterval() < s.baseReportInterval(),
		"near_quota_users": s.nearQuotaCount.Load(),
		"interval_sec":     int(s.desiredReportInterval() / time.Second),
	}

	// Limiter metrics.
	lm := s.limiter.SnapshotMetrics()
	m["limits"] = map[string]interface{}{
		"device_limit_events": lm.DeviceLimitEvents,
		"speed_limited_users": s.speedTracker.LimitedUserCount(),
	}

	return m
}

// computeConfigHash returns a deterministic hash of the node config.
// It uses JSON marshaling to ensure all fields are captured, ensuring that
// any configuration change correctly triggers a kernel reload.
func computeConfigHash(cfg *model.NodeSpec) string {
	if cfg == nil {
		return ""
	}
	h := sha256.New()
	// We marshal the entire config to be safe. Node config updates are low-frequency,
	// so the robustness of capturing all fields outweighs the micro-performance of manual hashing.
	data, _ := json.Marshal(cfg)
	h.Write(data)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// computeUserHash returns a deterministic hash of the user list for change detection.
// Uses direct byte encoding instead of binary.Write to avoid reflection overhead.
// NearQuota is deliberately excluded: it is reporting metadata, and
// including it would make every hint flip look like a user change
// and churn the kernel. Hint-only flips are applied separately via
// patchNearQuotaHints at the hash-equal call sites.
func computeUserHash(users []model.UserSpec) string {
	sorted := make([]model.UserSpec, len(users))
	copy(sorted, users)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })

	h := sha256.New()
	var buf [8]byte
	for _, u := range sorted {
		binary.LittleEndian.PutUint64(buf[:], uint64(u.ID))
		h.Write(buf[:])
		io.WriteString(h, u.UUID)
		binary.LittleEndian.PutUint64(buf[:], uint64(u.SpeedLimit))
		h.Write(buf[:])
		binary.LittleEndian.PutUint64(buf[:], uint64(u.DeviceLimit))
		h.Write(buf[:])
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// ─── Device management ──────────────────────────────────────────────────

// sendDeviceBatch reports the local device snapshot to the panel via WS.
//
// The snapshot is peeked from the tracker, not flushed: this consumer
// tracks the last hash it confirmed queued in s.wsAliveHash and skips
// unchanged snapshots, except that an unchanged snapshot is still
// force-resent every aliveForceResendInterval so panel-side device
// rows never age out of the panel's online window. On failure the hash is not advanced, so the next
// tick re-sends the same snapshot — no restore step is needed (unlike
// traffic deltas, a snapshot is still fully available on re-peek).
// handleWSStatus resets wsAliveHash on (re)connect because the panel
// clears its per-node device state when a node re-authenticates.
func (s *Service) sendDeviceBatch() {
	if s.wsClient == nil || !s.wsClient.IsConnected() {
		return
	}

	devices, hash := s.tracker.PeekAliveIPs()
	if !aliveSnapshotDue(hash, s.wsAliveHash, s.wsAliveSentAt, time.Now()) {
		nlog.Core().Debug("device snapshot unchanged, skipping")
		return
	}
	if err := s.wsClient.SendDeviceReport(devices); err != nil {
		nlog.Core().Warn("device snapshot send failed, will retry next tick", "error", err)
		return
	}
	s.wsAliveHash = hash
	s.wsAliveSentAt = time.Now()
	nlog.Core().Debug("device snapshot sent", "users", len(devices))
}

// reportDevices periodically reports device snapshot to panel.
func (s *Service) reportDevices() {
	s.sendDeviceBatch()
}

// ─── Runtime validation ─────────────────────────────────────────────────

func validateNodeRuntime(cfg *config.Config, kcfgSupported []string, spec *model.NodeSpec, tls kernel.TLSCert) error {
	if spec == nil {
		return fmt.Errorf("node spec is nil")
	}
	if !containsString(kcfgSupported, spec.Protocol) {
		return fmt.Errorf("protocol %q is not supported by kernel %q", spec.Protocol, cfg.Kernel.Type)
	}
	if err := validateTLSRequirements(spec, tls, cfgKernelType(cfg)); err != nil {
		return err
	}
	if err := validateRuntimeCertConfig(spec); err != nil {
		return err
	}
	return nil
}

func validateTLSRequirements(spec *model.NodeSpec, tls kernel.TLSCert, kernelType string) error {
	needsCert := false
	switch spec.Protocol {
	case "hysteria", "hysteria2", "tuic", "anytls":
		needsCert = true
	case "trojan":
		if spec.TLS != 2 {
			needsCert = true
		}
	case "vless", "vmess":
		// TLS == 1 is plain TLS (2 is Reality, which needs keys, not
		// a certificate, and is validated separately below). Without
		// this, a TLS-enabled vless/vmess node passed validation with
		// no certificate anywhere and only failed at kernel start.
		if spec.TLS == 1 {
			needsCert = true
		}
	}
	if needsCert && !hasUsableTLSConfig(spec, tls) {
		return fmt.Errorf("protocol %q requires TLS certificate files", spec.Protocol)
	}
	if spec.TLS == 2 {
		if err := validateRealityRequirements(spec, kernelType); err != nil {
			return err
		}
	}
	return nil
}

func hasUsableTLSConfig(spec *model.NodeSpec, tls kernel.TLSCert) bool {
	if tls.HasCert() {
		return true
	}
	if spec == nil || spec.CertConfig == nil {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
	switch mode {
	case "self":
		return true
	case "content":
		return strings.TrimSpace(spec.CertConfig.CertContent) != "" && strings.TrimSpace(spec.CertConfig.KeyContent) != ""
	case "file":
		return strings.TrimSpace(spec.CertConfig.CertFile) != "" && strings.TrimSpace(spec.CertConfig.KeyFile) != ""
	case "http":
		return strings.TrimSpace(spec.CertConfig.Domain) != ""
	case "dns":
		return strings.TrimSpace(spec.CertConfig.Domain) != "" && strings.TrimSpace(spec.CertConfig.DNSProvider) != ""
	default:
		return false
	}
}

func validateRuntimeCertConfig(spec *model.NodeSpec) error {
	if spec == nil || spec.CertConfig == nil {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
	if mode != "dns" {
		return nil
	}
	provider := strings.TrimSpace(spec.CertConfig.DNSProvider)
	if provider == "" {
		return fmt.Errorf("dns cert mode requires cert_config.dns_provider")
	}
	if _, ok := dnsproviders.Get(provider); !ok {
		return fmt.Errorf("unsupported cert_config.dns_provider %q (supported: %s)", provider, strings.Join(dnsproviders.CanonicalNames(), ", "))
	}
	return nil
}

func validateRealityRequirements(spec *model.NodeSpec, _ string) error {
	if spec.TLSSettings == nil {
		return fmt.Errorf("reality tls requires tls_settings")
	}
	privateKey := strings.TrimSpace(stringValue(spec.TLSSettings["private_key"]))
	serverName := strings.TrimSpace(stringValue(spec.TLSSettings["server_name"]))
	dest := strings.TrimSpace(stringValue(spec.TLSSettings["dest"]))
	if privateKey == "" {
		return fmt.Errorf("reality tls requires tls_settings.private_key")
	}
	if serverName == "" && dest == "" {
		return fmt.Errorf("reality tls requires tls_settings.server_name or tls_settings.dest")
	}
	return nil
}

func cfgKernelType(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(cfg.Kernel.Type))
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func stringValue(v any) string {
	switch value := v.(type) {
	case string:
		return value
	default:
		return ""
	}
}
