package egresseddie

// NOTE: This file is mostly AI generated and was cleaned up and
// reviewed by a human.

import (
	"slices"
	"time"

	"github.com/capnspacehook/egress-eddie/types"
)

// modelConn mirrors a single connection's entry in the real pendingRequests
// cache: reqs is a physical mirror of the stored slice (it may hold expired
// requests, exactly like the real one), and deadline is the connection-level
// TTL that mirrors the timedcache entry deadline.
type modelConn struct {
	reqs     []pendingReq
	deadline time.Time
}

// pendingModel is a faithful oracle for pendingRequests, shared by the
// pendingRequests unit test and the filter property test so the pending request
// logic is modeled in a single place.
type pendingModel struct {
	conns map[types.ConnectionID]*modelConn
	ttl   time.Duration
}

func newPendingModel(ttl time.Duration) *pendingModel {
	return &pendingModel{
		conns: make(map[types.ConnectionID]*modelConn),
		ttl:   ttl,
	}
}

// add mirrors pendingRequests.Add: a new connection is always accepted, an
// existing one only if there is room under maxPendingPerConn after pruning
// expired requests. A rejected add leaves the connection deadline untouched.
func (m *pendingModel) add(connID types.ConnectionID, ri types.RequestInfo) (accepted bool) {
	now := time.Now()
	newReq := pendingReq{ri: ri, deadline: now.Add(m.ttl)}

	c, ok := m.conns[connID]
	if !ok {
		m.conns[connID] = &modelConn{reqs: []pendingReq{newReq}, deadline: newReq.deadline}
		return true
	}

	if len(c.reqs) >= maxPendingPerConn {
		c.reqs = pruneExpired(c.reqs, now)
		if len(c.reqs) >= maxPendingPerConn {
			return false
		}
	}

	c.reqs = append(c.reqs, newReq)
	c.deadline = newReq.deadline
	return true
}

// take mirrors pendingRequests.Take: it removes and reports the live request
// matching respInfo, dropping the connection once its slice is empty.
func (m *pendingModel) take(connID types.ConnectionID, respInfo types.RequestInfo) (found, connExists bool) {
	c, ok := m.conns[connID]
	if !ok {
		return false, false
	}

	now := time.Now()
	idx := slices.IndexFunc(c.reqs, func(pr pendingReq) bool {
		return pr.ri == respInfo && now.Before(pr.deadline)
	})
	if idx != -1 {
		found = true
		c.reqs = slices.Delete(c.reqs, idx, idx+1)
		if len(c.reqs) == 0 {
			delete(m.conns, connID)
		}
	}

	return found, true
}

// pruneExpiredConns drops connections whose deadline has passed, mirroring the
// timedcache entry expiry. Per-request expired entries are left in place so
// reqs stays physically faithful to the real slice.
func (m *pendingModel) pruneExpiredConns(now time.Time) {
	for connID, c := range m.conns {
		if !now.Before(c.deadline) {
			delete(m.conns, connID)
		}
	}
}

// liveReqs returns the request infos on a connection whose per-request deadline
// is still in the future, in slice order so SampledFrom is reproducible.
func (m *pendingModel) liveReqs(connID types.ConnectionID, now time.Time) []types.RequestInfo {
	c, ok := m.conns[connID]
	if !ok {
		return nil
	}

	var ris []types.RequestInfo
	for _, r := range c.reqs {
		if now.Before(r.deadline) {
			ris = append(ris, r.ri)
		}
	}
	return ris
}

func (m *pendingModel) liveCount(connID types.ConnectionID, now time.Time) int {
	c, ok := m.conns[connID]
	if !ok {
		return 0
	}

	var n int
	for _, r := range c.reqs {
		if now.Before(r.deadline) {
			n++
		}
	}
	return n
}

func (m *pendingModel) len() int {
	return len(m.conns)
}
