package service

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/tracker"
	"golang.org/x/time/rate"
)

// syncFakeKernel is a kernel.Kernel with fail-able Start/Reload, local
// to this file so the sync-fix tests do not depend on the shared
// fakes in service_test.go.
type syncFakeKernel struct {
	running   bool
	startErr  error
	reloadErr error

	startCalls  int
	reloadCalls int
	updateCalls int
}

func (f *syncFakeKernel) Name() string                      { return "syncfake" }
func (f *syncFakeKernel) Protocols() []string               { return []string{"vless"} }
func (f *syncFakeKernel) Capabilities() kernel.Capabilities { return kernel.Capabilities{} }
func (f *syncFakeKernel) Start(_ *model.NodeSpec, _ []model.UserSpec, _ kernel.TLSCert) error {
	f.startCalls++
	if f.startErr != nil {
		return f.startErr
	}
	f.running = true
	return nil
}
func (f *syncFakeKernel) Stop()           { f.running = false }
func (f *syncFakeKernel) IsRunning() bool { return f.running }
func (f *syncFakeKernel) Reload(_ *model.NodeSpec, _ []model.UserSpec, _ kernel.TLSCert) error {
	f.reloadCalls++
	return f.reloadErr
}
func (f *syncFakeKernel) AddUsers(users []model.UserSpec) (int, error)    { return len(users), nil }
func (f *syncFakeKernel) RemoveUsers(users []model.UserSpec) (int, error) { return len(users), nil }
func (f *syncFakeKernel) UpdateUsers(users []model.UserSpec) (int, int, error) {
	f.updateCalls++
	return len(users), 0, nil
}
func (f *syncFakeKernel) GetUserTraffic(context.Context) (map[int][2]int64, map[int]map[string]bool, int, error) {
	return map[int][2]int64{}, map[int]map[string]bool{}, 0, nil
}
func (f *syncFakeKernel) CloseConnection(context.Context, string) error      { return nil }
func (f *syncFakeKernel) CloseUserConnections(context.Context, string) error { return nil }
func (f *syncFakeKernel) SetSpeedLimitFunc(fn func(string) *rate.Limiter)    { _ = fn }
func (f *syncFakeKernel) SetDeviceLimitFunc(fn func(string) (int, bool))     { _ = fn }
func (f *syncFakeKernel) UpdateGlobalDevices(map[int][]string)               {}
func (f *syncFakeKernel) ClearGlobalDevices()                                {}

// syncFakeSource is a controlplane.Source with a fail-able, counting
// Poll, local to this file. pollCalls is atomic: Poll runs on the
// service's pull goroutine while tests read the count.
type syncFakeSource struct {
	supportsPolling bool
	pollErr         error
	snapshot        controlplane.Snapshot
	pollCalls       atomic.Int64
}

func (f *syncFakeSource) Initial(context.Context, func() map[string]interface{}, chan<- controlplane.Event, chan<- controlplane.StatusChange) (controlplane.Bootstrap, error) {
	return controlplane.Bootstrap{}, nil
}
func (f *syncFakeSource) Poll(context.Context) (controlplane.Snapshot, error) {
	f.pollCalls.Add(1)
	if f.pollErr != nil {
		return controlplane.Snapshot{}, f.pollErr
	}
	return f.snapshot, nil
}
func (f *syncFakeSource) Discover(context.Context, func() map[string]interface{}, chan<- controlplane.Event, chan<- controlplane.StatusChange) (controlplane.PushClient, error) {
	return nil, nil
}
func (f *syncFakeSource) Metrics() controlplane.APIMetrics { return controlplane.APIMetrics{} }
func (f *syncFakeSource) SupportsPolling() bool            { return f.supportsPolling }
func (f *syncFakeSource) SupportsDiscovery() bool          { return false }

func newSyncTestService(k *syncFakeKernel, src controlplane.Source) *Service {
	sharedLimiter := limiter.New()
	s := &Service{
		cfg:          &config.Config{},
		kernel:       k,
		source:       src,
		tracker:      tracker.New(),
		limiter:      sharedLimiter,
		speedTracker: limiter.NewSpeedTracker(sharedLimiter),
		cert:         &fakeCertManager{},
		pullResults:  make(chan pullResult, 1),
	}
	k.SetSpeedLimitFunc(s.speedTracker.GetLimiter)
	k.SetDeviceLimitFunc(s.limiter.GetDeviceLimitByUUID)
	return s
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// Item 1 (poll error): a failed resync pull must clear wsResyncPending,
// otherwise every later requestWSResync no-ops on the CAS and the
// dropped update is never re-fetched while WS stays connected.
func TestResyncFlagClearedOnPollError(t *testing.T) {
	src := &syncFakeSource{supportsPolling: true, pollErr: errors.New("panel unreachable")}
	s := newSyncTestService(&syncFakeKernel{running: true}, src)

	s.requestWSResync(context.Background(), "test")
	waitFor(t, "resync flag to clear after poll error", func() bool {
		return !s.wsResyncPending.Load() && src.pollCalls.Load() == 1
	})

	// A later resync must not wedge either: the failed pull armed
	// the backoff, so this resync is skipped synchronously — but its
	// flag must still clear.
	waitFor(t, "failed pull to release pullActive", func() bool {
		return !s.pullActive.Load()
	})
	s.requestWSResync(context.Background(), "test again")
	if s.wsResyncPending.Load() {
		t.Fatal("wsResyncPending left set by backoff-skipped resync")
	}
	// With the backoff consumed, a further resync polls again.
	s.requestWSResync(context.Background(), "test once more")
	waitFor(t, "second resync pull to run", func() bool {
		return src.pollCalls.Load() == 2 && !s.wsResyncPending.Load()
	})
}

// Item 1 (backoff skip): the flag must also clear when the pull never
// starts because of backoff — synchronously, in pullViaAPIAsync.
func TestResyncFlagClearedOnBackoffSkip(t *testing.T) {
	src := &syncFakeSource{supportsPolling: true}
	s := newSyncTestService(&syncFakeKernel{running: true}, src)
	s.pullBackoff.onFailure()
	s.pullBackoff.onFailure()
	s.pullBackoff.onFailure()

	s.requestWSResync(context.Background(), "test")

	if s.wsResyncPending.Load() {
		t.Fatal("wsResyncPending still set after backoff-skipped pull")
	}
	if src.pollCalls.Load() != 0 {
		t.Fatalf("pollCalls = %d, want 0 (pull was skipped)", src.pollCalls.Load())
	}
}

// Item 1 (absorbed pull): a resync requested while another pull is
// in flight is absorbed by that pull, but its flag must not be left
// set — the in-flight pull may already have passed its own
// flag-clearing point, so nobody else would ever clear it.
func TestResyncFlagClearedWhenPullAlreadyInFlight(t *testing.T) {
	src := &syncFakeSource{supportsPolling: true}
	s := newSyncTestService(&syncFakeKernel{running: true}, src)
	if !s.pullActive.CompareAndSwap(false, true) {
		t.Fatal("precondition: pullActive should start false")
	}
	defer s.pullActive.Store(false)

	s.requestWSResync(context.Background(), "test")

	if s.wsResyncPending.Load() {
		t.Fatal("wsResyncPending left set when its pull was absorbed by an in-flight pull")
	}
	if src.pollCalls.Load() != 0 {
		t.Fatalf("pollCalls = %d, want 0 (no second pull started)", src.pollCalls.Load())
	}
}

// Item 2: a pull snapshot fetched before a WS event applied newer
// state must be discarded, not applied on top, and a fresh pull must
// be scheduled to converge.
func TestApplyPullResultDiscardsStaleEpoch(t *testing.T) {
	wsUser := model.UserSpec{ID: 1, UUID: "uuid-ws"}
	staleUser := model.UserSpec{ID: 2, UUID: "uuid-stale"}
	src := &syncFakeSource{
		supportsPolling: true,
		snapshot:        controlplane.Snapshot{Users: []model.UserSpec{wsUser}},
	}
	k := &syncFakeKernel{running: true}
	s := newSyncTestService(k, src)
	s.updateUserState([]model.UserSpec{wsUser})
	s.stateEpoch = 5

	stale := pullResult{
		epoch:    4, // fetched before the WS state landed
		users:    []model.UserSpec{staleUser},
		userHash: computeUserHash([]model.UserSpec{staleUser}),
	}
	s.applyPullResult(context.Background(), stale)

	if len(s.lastUsers) != 1 || s.lastUsers[0].UUID != "uuid-ws" {
		t.Fatalf("lastUsers = %+v, want the WS state preserved", s.lastUsers)
	}
	// The discard must schedule a fresh pull.
	waitFor(t, "fresh pull after discard", func() bool { return src.pollCalls.Load() == 1 })
	select {
	case fresh := <-s.pullResults:
		s.applyPullResult(context.Background(), fresh)
	case <-time.After(2 * time.Second):
		t.Fatal("fresh pull result never arrived")
	}
	if len(s.lastUsers) != 1 || s.lastUsers[0].UUID != "uuid-ws" {
		t.Fatalf("lastUsers after fresh pull = %+v, want WS user", s.lastUsers)
	}
}

// Item 2 (cert preservation): CertRenewed is consume-on-read, so a
// cert renewal captured by a discarded pull would be invisible to
// the fresh pull. The discard path must still restart the kernel
// with the committed config.
func TestApplyPullResultDiscardStillHonorsCertChange(t *testing.T) {
	user := model.UserSpec{ID: 1, UUID: "uuid-1"}
	src := &syncFakeSource{supportsPolling: true}
	k := &syncFakeKernel{running: true}
	s := newSyncTestService(k, src)
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.updateUserState([]model.UserSpec{user})
	s.stateEpoch = 3

	s.applyPullResult(context.Background(), pullResult{epoch: 2, certChanged: true})

	if k.reloadCalls != 1 {
		t.Fatalf("reloadCalls = %d, want 1 (cert restart with committed config)", k.reloadCalls)
	}
}

// Item 3: when Reload and the fallback Start both fail, the new
// config must NOT be committed — the old hash stays so the update is
// retried (here: via the track tick's re-pull once the kernel
// recovers) instead of being swallowed by the hash gate forever.
func TestConfigApplyFailureKeepsOldHashAndRetries(t *testing.T) {
	user := model.UserSpec{ID: 1, UUID: "uuid-1"}
	oldCfg := &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	newCfg := &model.NodeSpec{Protocol: "vless", ServerPort: 8443}
	oldHash := computeConfigHash(oldCfg)

	src := &syncFakeSource{
		supportsPolling: true,
		snapshot:        controlplane.Snapshot{Config: newCfg, Users: []model.UserSpec{user}},
	}
	k := &syncFakeKernel{
		running:   true,
		reloadErr: errors.New("reload boom"),
		startErr:  errors.New("start boom"),
	}
	s := newSyncTestService(k, src)
	s.lastConfig = oldCfg
	s.lastConfigHash = oldHash
	s.updateUserState([]model.UserSpec{user})

	s.handleWSEvent(context.Background(), controlplane.Event{
		Type:   controlplane.EventSyncConfig,
		Config: newCfg,
	})

	if s.lastConfigHash != oldHash {
		t.Fatalf("lastConfigHash = %q, want old hash %q retained after failed apply", s.lastConfigHash, oldHash)
	}
	if s.lastConfig.ServerPort != 443 {
		t.Fatalf("lastConfig port = %d, want 443 (new config must not commit)", s.lastConfig.ServerPort)
	}
	if !s.configSyncPending {
		t.Fatal("configSyncPending not set after failed config apply")
	}

	// Kernel recovers; the track tick re-pulls and the config lands.
	k.reloadErr = nil
	k.startErr = nil
	s.trackAndEnforce(context.Background())
	select {
	case result := <-s.pullResults:
		s.applyPullResult(context.Background(), result)
	case <-time.After(2 * time.Second):
		t.Fatal("retry pull result never arrived")
	}
	if s.lastConfigHash != computeConfigHash(newCfg) {
		t.Fatalf("lastConfigHash = %q, want new config hash after retry", s.lastConfigHash)
	}
	if s.configSyncPending {
		t.Fatal("configSyncPending still set after successful retry")
	}
}

// Item 4: a pending full sync with a stopped kernel must be
// reconciled by starting the kernel from the landed state on the
// track tick, not dropped by the early not-running return.
func TestTrackAndEnforceStartsStoppedKernelWhenSyncPending(t *testing.T) {
	k := &syncFakeKernel{running: false}
	s := newSyncTestService(k, &syncFakeSource{supportsPolling: true})
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.updateUserState([]model.UserSpec{{ID: 1, UUID: "uuid-1"}})
	s.pendingKernelSync = true

	s.trackAndEnforce(context.Background())

	if !k.running {
		t.Fatal("kernel not started by track tick reconciliation")
	}
	if k.startCalls != 1 {
		t.Fatalf("startCalls = %d, want 1", k.startCalls)
	}
	if s.pendingKernelSync {
		t.Fatal("pendingKernelSync still set after successful start")
	}
}
