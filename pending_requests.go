package egresseddie

import (
	"slices"
	"time"

	"go.uber.org/zap"

	"github.com/capnspacehook/egress-eddie/timedcache"
	"github.com/capnspacehook/egress-eddie/types"
)

// TODO: make configurable?
const maxPendingPerConn = 64

type pendingRequests struct {
	cache *timedcache.TimedCache[types.ConnectionID, []pendingReq]
	ttl   time.Duration
}

type pendingReq struct {
	ri       types.RequestInfo
	deadline time.Time
}

func newPendingRequests(logger *zap.Logger, ttl time.Duration) *pendingRequests {
	return &pendingRequests{
		cache: timedcache.New[types.ConnectionID, []pendingReq](logger),
		ttl:   ttl,
	}
}

// Add adds a pending request to a timed cache keyed by the connection ID.
// False will be returned if the connection already has too many pending
// requests; the caller should drop the request in this case.
func (p *pendingRequests) Add(connID types.ConnectionID, ri types.RequestInfo) (accepted bool) {
	now := time.Now()
	newReq := pendingReq{
		ri:       ri,
		deadline: now.Add(p.ttl),
	}

	created := p.cache.Upsert(connID, []pendingReq{newReq}, p.ttl, func(existing []pendingReq) (_ []pendingReq, wantTTLUpdate bool) {
		if len(existing) >= maxPendingPerConn {
			// if the number of pending requests is at the max, prune
			// expired requests; only accept the new request if we were
			// able to make room for it
			existing = pruneExpired(existing, now)
			if len(existing) >= maxPendingPerConn {
				// don't update the deadline, this would enable an
				// attacker to keep a connection alive indefinitely
				return existing, false
			}
		}

		accepted = true
		return append(existing, newReq), true
	})

	return created || accepted
}

func pruneExpired(reqs []pendingReq, now time.Time) []pendingReq {
	i := 0
	// all pending requests share the same ttl, so deadlines ascend
	// with the position in the slice
	for i < len(reqs) && !now.Before(reqs[i].deadline) {
		i++
	}
	return slices.Delete(reqs, 0, i)
}

// Take returns the request info that matches the response info for
// the given connection ID; if the request info exists found will be
// true, and if the connection ID exists connExists will be true.
func (p *pendingRequests) Take(connID types.ConnectionID, respInfo types.RequestInfo) (reqInfo types.RequestInfo, found, connExists bool) {
	now := time.Now()

	connExists = p.cache.UpdateFunc(connID, func(existing []pendingReq) ([]pendingReq, bool) {
		idx := slices.IndexFunc(existing, func(pr pendingReq) bool {
			return pr.ri == respInfo && now.Before(pr.deadline)
		})
		if idx != -1 {
			reqInfo = existing[idx].ri
			found = true
			// remove the pending request
			existing = slices.Delete(existing, idx, idx+1)
		}

		// drop the entry once nothing is outstanding
		return existing, len(existing) == 0
	})

	return reqInfo, found, connExists
}

func (p *pendingRequests) Exists(connID types.ConnectionID) bool {
	return p.cache.Exists(connID)
}

func (p *pendingRequests) Len() int {
	return p.cache.Len()
}

func (p *pendingRequests) Stop() {
	p.cache.Stop()
}
