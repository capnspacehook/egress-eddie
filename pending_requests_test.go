package egresseddie

// NOTE: This file is mostly AI generated and was cleaned up and
// reviewed by a human.

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"codeberg.org/miekg/dns"
	"pgregory.net/rapid"

	"github.com/capnspacehook/egress-eddie/resolve"
	"github.com/capnspacehook/egress-eddie/types"
)

var (
	pendingReqIDs   = []uint16{0, 1, 2, 3}
	pendingReqNames = []string{"a.test.", "b.test."}
)

func TestPendingRequests(t *testing.T) {
	t.Parallel()

	rapid.Check(t, testPendingRequests)
}

func FuzzPendingRequests(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(testPendingRequests))
}

func testPendingRequests(t *rapid.T) {
	rapid.SyncTest(t, func(t *rapid.T) {
		p := newPendingRequests(createLogger(t), resolve.DNSQueryTimeout)
		t.Cleanup(p.Stop)

		m := newPendingModel(resolve.DNSQueryTimeout)
		t.Repeat(map[string]func(*rapid.T){
			"add requests": func(t *rapid.T) {
				ep := drawPendingEndpoint(t, m, false)
				connID := ep.connID()
				n := rapid.IntRange(1, maxPendingPerConn/2).Draw(t, "adds")
				// spread the requests over time to make their deadlines different
				gap := time.Duration(rapid.IntRange(0, 2).Draw(t, "addGap")) * time.Second

				for i := range n {
					if i > 0 && gap != 0 {
						time.Sleep(gap)
					}

					ri := drawPendingReqInfo(t, "add")

					want := m.add(connID, ri)
					if got := p.Add(connID, ri); got != want {
						t.Logf("add %d/%d", i+1, n)
						t.Fatalf("add accepted: want %t got %t", want, got)
					}
				}
			},
			"take requests": func(t *rapid.T) {
				ep := drawPendingEndpoint(t, m, true)
				connID := ep.connID()
				n := rapid.IntRange(1, maxPendingPerConn/2).Draw(t, "takes")

				for i := range n {
					ri := drawRespInfo(t, m, connID)

					wantFound, wantConnExists := m.take(connID, ri)
					gotReqInfo, gotFound, gotConnExists := p.Take(connID, ri)
					if gotConnExists != wantConnExists {
						t.Logf("take %d/%d", i+1, n)
						t.Fatalf("take connExists: want %t got %t", wantConnExists, gotConnExists)
					}
					if gotFound != wantFound {
						t.Logf("take %d/%d", i+1, n)
						t.Fatalf("take found: want %t got %t", wantFound, gotFound)
					}
					if gotFound && gotReqInfo != ri {
						t.Fatalf("take reqInfo: want %+v got %+v", ri, gotReqInfo)
					}
				}
			},
			"sleep": func(t *rapid.T) {
				secs := rapid.IntRange(1, 30).Draw(t, "secs")
				time.Sleep(time.Second * time.Duration(secs))
			},
			"": func(t *rapid.T) {
				synctest.Wait()

				now := time.Now()

				var wantAtLeast, wantAtMost int
				for connID, c := range m.conns {
					if m.liveCount(connID, now) > 0 {
						wantAtLeast++
						if !p.Exists(connID) {
							t.Logf("connID=%s live=%d", connID, m.liveCount(connID, now))
							t.Fatal("connection with live requests should exist")
						}
					}
					if now.Before(c.deadline) {
						wantAtMost++
					} else if p.Exists(connID) {
						t.Logf("connID=%s ttlPast=%s", connID, now.Sub(c.deadline))
						t.Fatal("connection should have been removed due to ttl")
					}

					checkPendingRequests(t, p, connID)
				}

				// Exact equality isn't checkable: Take only drops an entry
				// once the real slice is empty, and that slice can still
				// hold expired requests the model has deliberately
				// forgotten. So bracket instead.
				if got := p.Len(); got < wantAtLeast || got > wantAtMost {
					t.Fatalf("connections: want between %d and %d got %d", wantAtLeast, wantAtMost, got)
				}

				m.pruneExpiredConns(now)
			},
		})
	})
}

func checkPendingRequests(t *rapid.T, p *pendingRequests, connID types.ConnectionID) {
	reqs, ok := p.cache.Lookup(connID)
	if !ok {
		return
	}

	if len(reqs) > maxPendingPerConn {
		t.Fatalf("connID=%s pending requests: %d exceeds max of %d", connID, len(reqs), maxPendingPerConn)
	}

	for i, r := range reqs {
		if r.deadline.IsZero() {
			t.Logf("connID=%s reqs=%d", connID, len(reqs))
			t.Fatalf("pending request %d has a zero deadline", i)
		}
		if i > 0 && r.deadline.Before(reqs[i-1].deadline) {
			t.Logf("connID=%s reqs=%d", connID, len(reqs))
			t.Fatalf("pending request %d deadline precedes that of %d", i, i-1)
		}
	}
}

func drawPendingReqInfo(t *rapid.T, label string) types.RequestInfo {
	return types.RequestInfo{
		ID:     rapid.SampledFrom(pendingReqIDs).Draw(t, label+"ID"),
		Name:   rapid.SampledFrom(pendingReqNames).Draw(t, label+"Name"),
		Type:   dns.TypeA,
		Opcode: dns.OpcodeQuery,
		Class:  dns.ClassINET,
	}
}

func drawRespInfo(t *rapid.T, m *pendingModel, connID types.ConnectionID) types.RequestInfo {
	c, ok := m.conns[connID]
	if ok && len(c.reqs) > 0 && rapid.Bool().Draw(t, "takePending") {
		ris := make([]types.RequestInfo, len(c.reqs))
		for i, r := range c.reqs {
			ris[i] = r.ri
		}
		return rapid.SampledFrom(ris).Draw(t, "pendingReqInfo")
	}

	ri := drawPendingReqInfo(t, "take")
	if rapid.IntRange(0, 4).Draw(t, "offPool") == 0 {
		// force a request that cannot be outstanding
		ri.ID = 0xffff
	}
	return ri
}

func drawPendingEndpoint(t *rapid.T, m *pendingModel, liveOnly bool) endpoint {
	var conns []types.ConnectionID
	for connID, c := range m.conns {
		if !liveOnly || len(c.reqs) > 0 {
			conns = append(conns, connID)
		}
	}
	if len(conns) > 0 && rapid.Bool().Draw(t, "drawFromPending") {
		// sort the connection IDs to make tests reproducible
		slices.SortFunc(conns, func(a, b types.ConnectionID) int {
			if c := a.Src.Compare(b.Src); c != 0 {
				return c
			}
			return a.Dst.Compare(b.Dst)
		})
		connID := rapid.SampledFrom(conns).Draw(t, "pendingConn")
		return endpoint{
			client: connID.Src.Addr(),
			server: connID.Dst.Addr(),
			port:   connID.Src.Port(),
		}
	}

	return drawEndpoint(t, rapid.Bool().Draw(t, "ipv6"))
}
