package tracker

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/cedar2025/xboard-node/internal/nlog"
)

// snapshot is an immutable point-in-time view of tracker state.
// It is swapped atomically so readers never block writers.
type snapshot struct {
	traffic   map[int][2]int64        // userID → [upload, download] delta
	aliveIPs  map[int]map[string]bool // userID → set of source IPs
	online    map[int]int             // userID → distinct IP count
	connCount int
	inSpeed   int64
	outSpeed  int64
}

// Tracker computes per-user traffic deltas from cumulative counters
// provided by the kernel, and accumulates totals for panel reporting.
//
// Architecture: the kernel maintains per-user atomic counters and IP sets.
// Each tick, the service calls Process() with cumulative per-user traffic.
// Tracker computes deltas against the previous cycle's values — O(users),
// not O(connections).
//
// Thread safety: Process() acquires mu to update internal state, then
// atomically publishes a new snapshot. All read methods (Flush*,
// CurrentOnline, LogStats, *Speed) read the snapshot lock-free.
// This eliminates contention between the 10s Process tick and the 60s
// flush/push tick.
type Tracker struct {
	mu sync.Mutex

	// lastSeen stores the cumulative traffic from the previous Process() call.
	// Protected by mu — only written by Process.
	lastSeen map[int][2]int64 // userID → [upload, download] cumulative

	// pending accumulates deltas between flushes.
	// Protected by mu — written by Process, drained by FlushTraffic.
	pendingTraffic map[int][2]int64

	// live holds the current snapshot, swapped atomically.
	// Readers load this pointer without any lock.
	live atomic.Pointer[snapshot]

	// restoredAliveIPs holds alive IPs saved by RestoreAliveIPs after a
	// failed panel push. They are merged into the next FlushAliveIPs
	// output even when the live snapshot hash is unchanged; without this
	// separate store, restored data was merged into the flush buffer and
	// then discarded by the next hash-equal flush, so it was never sent.
	restoredAliveIPs map[int][]string

	// lastAliveIPsHash detects changes to avoid duplicate reports.
	lastAliveIPsHash string

	// intervalSeconds is the seconds between Process ticks (the
	// track_interval config, default 10). InboundSpeed/OutboundSpeed
	// divide per-cycle bytes by this value; the old code hardcoded /10,
	// so any other track_interval made reported speeds wrong by the
	// ratio interval/10.
	intervalSeconds int64
}

// New creates a Tracker with the default 10s process interval.
func New() *Tracker {
	return NewWithInterval(10)
}

// NewWithInterval creates a Tracker whose speed calculation divides
// per-cycle bytes by interval seconds. Non-positive values fall back
// to 10s (the config default); config validation should also reject
// them, this is defense in depth.
func NewWithInterval(interval int) *Tracker {
	if interval <= 0 {
		interval = 10
	}
	t := &Tracker{
		lastSeen:         make(map[int][2]int64),
		pendingTraffic:   make(map[int][2]int64),
		restoredAliveIPs: make(map[int][]string),
		intervalSeconds:  int64(interval),
	}
	// Publish initial empty snapshot.
	t.live.Store(&snapshot{
		traffic:  make(map[int][2]int64),
		aliveIPs: make(map[int]map[string]bool),
		online:   make(map[int]int),
	})
	return t
}

// Process computes per-user traffic deltas from cumulative kernel counters.
// Also stores alive IPs and connection count. O(users).
//
// This is the only writer to lastSeen and pendingTraffic.
// After computing deltas, it publishes a new snapshot for lock-free reads.
func (t *Tracker) Process(
	cumTraffic map[int][2]int64,
	kernelAliveIPs map[int]map[string]bool,
	connCount int,
) {
	t.mu.Lock()
	defer t.mu.Unlock()

	var cycleIn, cycleOut int64

	for uid, cum := range cumTraffic {
		prev := t.lastSeen[uid]
		deltaUp := cum[0] - prev[0]
		deltaDown := cum[1] - prev[1]

		// Guard against counter reset (kernel restart).
		if deltaUp < 0 {
			deltaUp = cum[0]
		}
		if deltaDown < 0 {
			deltaDown = cum[1]
		}

		t.lastSeen[uid] = cum

		if deltaUp > 0 || deltaDown > 0 {
			cur := t.pendingTraffic[uid]
			cur[0] += deltaUp
			cur[1] += deltaDown
			t.pendingTraffic[uid] = cur

			cycleOut += deltaUp
			cycleIn += deltaDown
		}
	}

	// Compute online from alive IPs.
	online := make(map[int]int, len(kernelAliveIPs))
	for uid, ips := range kernelAliveIPs {
		online[uid] = len(ips)
	}

	// Publish new snapshot (readers will see this atomically).
	t.live.Store(&snapshot{
		traffic:   copyTrafficMap(t.pendingTraffic),
		aliveIPs:  kernelAliveIPs, // kernel provides fresh copy each tick
		online:    online,
		connCount: connCount,
		inSpeed:   cycleIn,
		outSpeed:  cycleOut,
	})
}

// FlushTraffic returns accumulated per-user traffic and resets the pending buffer.
// Lock-free: reads from live snapshot, then acquires mu only to drain.
func (t *Tracker) FlushTraffic() map[int][2]int64 {
	t.mu.Lock()
	data := t.pendingTraffic
	t.pendingTraffic = make(map[int][2]int64, len(data))
	t.mu.Unlock()
	return data
}

// RestoreTraffic adds traffic back (used when push to panel fails).
func (t *Tracker) RestoreTraffic(data map[int][2]int64) {
	t.mu.Lock()
	for uid, d := range data {
		cur := t.pendingTraffic[uid]
		cur[0] += d[0]
		cur[1] += d[1]
		t.pendingTraffic[uid] = cur
	}
	t.mu.Unlock()
}

// HasTraffic returns true if there is accumulated traffic to report.
func (t *Tracker) HasTraffic() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.pendingTraffic) > 0
}

// FlushAliveIPs returns per-user alive IPs as a fresh copy (callers may
// hold or mutate the result; it must never alias tracker state). It
// returns nil only when the live snapshot is unchanged AND there is no
// restored data pending; restored data from a failed push is merged in
// even when the snapshot hash is unchanged, so it is actually re-sent.
func (t *Tracker) FlushAliveIPs() map[int][]string {
	s := t.live.Load()

	t.mu.Lock()
	defer t.mu.Unlock()

	// Calculate hash of current aliveIPs
	currentHash := calcAliveIPsHash(s.aliveIPs)

	// If no changes and nothing restored, return nil to avoid duplicate
	// reporting.
	if currentHash == t.lastAliveIPsHash && len(t.restoredAliveIPs) == 0 {
		return nil
	}

	t.lastAliveIPsHash = currentHash

	out := make(map[int][]string, len(s.aliveIPs)+len(t.restoredAliveIPs))
	for uid, ips := range s.aliveIPs {
		list := make([]string, 0, len(ips))
		for ip := range ips {
			list = append(list, ip)
		}
		sort.Strings(list)
		out[uid] = list
	}
	// Merge restored entries (deduped) and clear them: they are now part
	// of this flush, and a failed flush will re-restore them via
	// RestoreAliveIPs if the push fails again.
	for uid, ipList := range t.restoredAliveIPs {
		existing := out[uid]
		seen := make(map[string]struct{}, len(existing)+len(ipList))
		for _, ip := range existing {
			seen[ip] = struct{}{}
		}
		for _, ip := range ipList {
			if _, ok := seen[ip]; !ok {
				existing = append(existing, ip)
				seen[ip] = struct{}{}
			}
		}
		out[uid] = existing
	}
	t.restoredAliveIPs = make(map[int][]string)

	return out
}

// PeekAliveIPs returns a fresh copy of the current alive-IP snapshot
// together with its change hash, WITHOUT consuming anything: the
// internal last-flushed hash and the restored-IP store are untouched,
// so any number of consumers can peek the same snapshot. Each consumer
// tracks the last hash it successfully delivered and re-peeks until its
// send succeeds — unlike traffic deltas, a snapshot needs no
// flush/restore cycle, because a failed send is retried simply by not
// advancing the consumer's hash. The returned map never aliases tracker
// state; callers may hold or mutate it.
func (t *Tracker) PeekAliveIPs() (map[int][]string, string) {
	s := t.live.Load()

	out := make(map[int][]string, len(s.aliveIPs))
	for uid, ips := range s.aliveIPs {
		list := make([]string, 0, len(ips))
		for ip := range ips {
			list = append(list, ip)
		}
		sort.Strings(list)
		out[uid] = list
	}
	return out, calcAliveIPsHash(s.aliveIPs)
}

// calcAliveIPsHash computes a deterministic hash for change detection.
func calcAliveIPsHash(aliveIPs map[int]map[string]bool) string {
	if len(aliveIPs) == 0 {
		return ""
	}

	h := sha256.New()

	// Sort user IDs for consistent hashing
	userIDs := make([]int, 0, len(aliveIPs))
	for uid := range aliveIPs {
		userIDs = append(userIDs, uid)
	}
	sort.Ints(userIDs)

	for _, uid := range userIDs {
		ips := aliveIPs[uid]
		// Sort IPs for consistent hashing
		ipList := make([]string, 0, len(ips))
		for ip := range ips {
			ipList = append(ipList, ip)
		}
		sort.Strings(ipList)

		// Write user ID and IPs to hash
		h.Write([]byte{byte(uid >> 24), byte(uid >> 16), byte(uid >> 8), byte(uid)})
		for _, ip := range ipList {
			h.Write([]byte(ip))
		}
	}

	return hex.EncodeToString(h.Sum(nil))
}

// CurrentOnline returns a snapshot copy of user_id → device count (distinct IPs).
// Lock-free: reads from live snapshot.
func (t *Tracker) CurrentOnline() map[int]int {
	s := t.live.Load()
	cp := make(map[int]int, len(s.online))
	for k, v := range s.online {
		cp[k] = v
	}
	return cp
}

// RestoreAliveIPs saves alive IPs for re-sending after a failed panel
// push. They are kept in a dedicated store (not the flush output), so the
// next FlushAliveIPs merges them even when the live snapshot hash is
// unchanged — previously they were merged into the flush buffer and then
// silently dropped by the hash-equal fast path.
func (t *Tracker) RestoreAliveIPs(data map[int][]string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.restoredAliveIPs == nil {
		t.restoredAliveIPs = make(map[int][]string)
	}
	for uid, ipList := range data {
		ips := t.restoredAliveIPs[uid]
		if ips == nil {
			ips = make([]string, 0, len(ipList))
		}
		// Use map for O(n) dedup instead of O(n²) linear search
		existMap := make(map[string]struct{}, len(ips)+len(ipList))
		for _, existing := range ips {
			existMap[existing] = struct{}{}
		}
		for _, ip := range ipList {
			if _, exists := existMap[ip]; !exists {
				ips = append(ips, ip)
				existMap[ip] = struct{}{}
			}
		}
		t.restoredAliveIPs[uid] = ips
	}
}

// LogStats logs current tracking statistics.
// Lock-free: reads from live snapshot.
func (t *Tracker) LogStats() {
	s := t.live.Load()
	nlog.TrackerStats(s.connCount, len(s.online))
}

// ActiveConnections returns the last observed active connection count.
// Lock-free: reads from live snapshot.
func (t *Tracker) ActiveConnections() int {
	return t.live.Load().connCount
}

// TotalConnections is deprecated — no longer tracked per-connection.
// Returns 0 for backward compatibility.
func (t *Tracker) TotalConnections() int64 {
	return 0
}

// InboundSpeed returns the last observed inbound (download) speed in bytes/second.
// Lock-free: reads from live snapshot.
func (t *Tracker) InboundSpeed() int64 {
	interval := t.intervalSeconds
	if interval <= 0 {
		interval = 10
	}
	return t.live.Load().inSpeed / interval
}

// OutboundSpeed returns the last observed outbound (upload) speed in bytes/second.
// Lock-free: reads from live snapshot.
func (t *Tracker) OutboundSpeed() int64 {
	interval := t.intervalSeconds
	if interval <= 0 {
		interval = 10
	}
	return t.live.Load().outSpeed / interval
}

// copyTrafficMap creates a shallow copy of the traffic map.
func copyTrafficMap(src map[int][2]int64) map[int][2]int64 {
	dst := make(map[int][2]int64, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
