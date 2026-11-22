package machine

import (
	"context"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/panel"
)

// Item 5: a rediscovery run whose generation has been superseded by
// a newer run must not act on its snapshot.
func TestDiscoverGenerationStaleDetection(t *testing.T) {
	o := &Orchestrator{}
	g1 := o.beginDiscover()
	if o.discoverStale(g1) {
		t.Fatal("fresh generation reported stale")
	}
	g2 := o.beginDiscover()
	if !o.discoverStale(g1) {
		t.Fatal("superseded generation not reported stale")
	}
	if o.discoverStale(g2) {
		t.Fatal("newest generation reported stale")
	}
}

// Item 6: the disconnect clock starts on the first disconnect
// notification, is not restarted by repeats, clears on reconnect,
// and is reset when a client is (re)assigned.
func TestWSDisconnectClock(t *testing.T) {
	o := &Orchestrator{
		nodes:     make(map[int]*nodeHandle),
		mailboxes: make(map[int]*controlplane.NodeMailbox),
		statuses:  make(map[int]chan<- controlplane.StatusChange),
	}
	if o.wsDisconnectedFor() != 0 {
		t.Fatal("fresh orchestrator should have no disconnect duration")
	}

	o.onWSStatus(panel.WSStatusChange{Connected: false})
	if o.wsDisconnectedAt.IsZero() {
		t.Fatal("disconnect did not start the clock")
	}
	first := o.wsDisconnectedAt

	// Repeated disconnect notifications (failed reconnect attempts
	// notify false every loop) must not restart the clock.
	o.onWSStatus(panel.WSStatusChange{Connected: false})
	if !o.wsDisconnectedAt.Equal(first) {
		t.Fatal("repeated disconnect restarted the clock")
	}

	o.onWSStatus(panel.WSStatusChange{Connected: true})
	if !o.wsDisconnectedAt.IsZero() || o.wsDisconnectedFor() != 0 {
		t.Fatal("reconnect did not clear the clock")
	}

	// A stale timestamp plus a client (re)assignment resets the
	// window: the watchdog measures the new client's own outage.
	o.onWSStatus(panel.WSStatusChange{Connected: false})
	o.setWSClient(nil, nil)
	if !o.wsDisconnectedAt.IsZero() {
		t.Fatal("setWSClient did not reset the disconnect clock")
	}
}

// Item 7: nodes bound to nil or to a previous shared client are the
// ones selected for WS adoption restarts; nodes bound to the current
// client are left alone.
func TestNodesWithStalePush(t *testing.T) {
	current := &panel.WSClient{}
	previous := &panel.WSClient{}
	o := &Orchestrator{
		nodes: map[int]*nodeHandle{
			1: {spec: panel.MachineNode{ID: 1}, pushClient: nil},
			2: {spec: panel.MachineNode{ID: 2}, pushClient: current},
			3: {spec: panel.MachineNode{ID: 3}, pushClient: previous},
		},
	}

	stale := o.nodesWithStalePush(current)
	got := make(map[int]bool, len(stale))
	for _, spec := range stale {
		got[spec.ID] = true
	}
	if len(stale) != 2 || !got[1] || !got[3] {
		t.Fatalf("stale = %+v, want nodes 1 (never bound) and 3 (previous client)", stale)
	}

	// Adoption with no current client is a no-op and must not touch
	// running nodes.
	o.setWSClient(nil, nil)
	o.adoptWSForRunningNodes(context.Background())
	if len(o.nodes) != 3 {
		t.Fatal("adoption without a client changed the node set")
	}
}

// Item 8: kernel re-evaluation is throttled per node — a node checked
// moments ago is not re-fetched (this path must return before any
// panel call, which is what keeps it cheap on every rediscovery).
func TestReevaluateNodeKernelThrottled(t *testing.T) {
	o := &Orchestrator{
		nodes: map[int]*nodeHandle{
			7: {kernelType: "singbox", lastKernelCheck: time.Now()},
		},
	}
	// o.client is nil: reaching the fetch would panic, so a clean
	// return proves the throttle short-circuited.
	o.reevaluateNodeKernel(context.Background(), panel.MachineNode{ID: 7, Type: "vless"})
	// Unknown nodes are ignored.
	o.reevaluateNodeKernel(context.Background(), panel.MachineNode{ID: 99, Type: "vless"})
}
