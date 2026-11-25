package egresseddie

import (
	"bytes"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"go.uber.org/zap"
	"pgregory.net/rapid"

	"github.com/capnspacehook/egress-eddie/utils"
)

var (
	testDebugLogging = flag.Bool("debug-log", false, "enable debug logging in tests")

	returnedRcodes = []uint16{dns.RcodeSuccess, dns.RcodeFormatError, dns.RcodeRefused, dns.RcodeServerFailure}
)

func newTestLogger(t rapid.TB) *zap.Logger {
	t.Helper()

	if !*testDebugLogging {
		return zap.NewNop()
	}

	logger, err := zap.NewDevelopment()
	if err != nil {
		t.Fatalf("error creating logger: %v", err)
	}
	return logger
}

func FuzzHandler(f *testing.F) {
	packetDir := filepath.Join("testdata", "dns_packets")
	requestDir := filepath.Join(packetDir, "requests")
	requestFiles, err := os.ReadDir(requestDir)
	if err != nil {
		f.Fatalf("error reading request packets directory: %v", err)
	}
	responseDir := filepath.Join(packetDir, "responses")
	responseFiles, err := os.ReadDir(responseDir)
	if err != nil {
		f.Fatalf("error reading response packets directory: %v", err)
	}
	if len(requestFiles) != len(responseFiles) {
		f.Fatalf("request and response directories have different number of files")
	}

	for i := range requestFiles {
		reqFile := requestFiles[i]
		respFile := responseFiles[i]
		if reqFile.IsDir() || respFile.IsDir() {
			f.Fatalf("request and response files must be regular files")
		}

		reqPath := filepath.Join(requestDir, reqFile.Name())
		reqBytes, err := os.ReadFile(reqPath)
		if err != nil {
			f.Fatalf("error reading request packet file: %v", err)
		}

		respPath := filepath.Join(responseDir, respFile.Name())
		respBytes, err := os.ReadFile(respPath)
		if err != nil {
			f.Fatalf("error reading response packet file: %v", err)
		}

		f.Add(reqBytes, respBytes, false, false)
		f.Add(reqBytes, respBytes, true, false)
		f.Add(reqBytes, respBytes, false, true)
		f.Add(reqBytes, respBytes, true, true)
	}

	logger := newTestLogger(f)

	me := NewMockEnforcer(logger)
	sender := &MockSender{}

	// TODO: create random valid config with rapid?
	config := &Config{
		TableName: "egress-eddie",
		Filters: []FilterOptions{{
			Name:             "fuzz",
			ListenPort:       53,
			MinTTL:           new(30 * time.Second),
			MaxTTL:           new(24 * time.Hour),
			DisallowedAction: "refusedRcode",
			AllowedDomains:   []string{allowedDomain, "bar", "baz.barf", "*.domain.org", "num[2-7].bers.lab"},
			AllowedTargets:   []string{allowedTarget},
		}},
		sender:          sender,
		enforcerCreator: func(name string, logger *zap.Logger) Enforcer { return me },
	}
	if err := checkConfig(config); err != nil {
		f.Fatalf("checking config: %v", err)
	}

	filters, err := CreateFilters(logger, config, false, *testDebugLogging)
	if err != nil {
		f.Fatalf("creating servers: %v", err)
	}
	f.Cleanup(func() { CloseFilters(filters) })

	filter := filters[0]
	w := NewMockResponseWriter("mock")

	f.Fuzz(func(t *testing.T, reqBytes []byte, respBytes []byte, udpUpstream, permissiveMode bool) {
		req := &dns.Msg{Data: bytes.Clone(reqBytes)}
		// matches how dns.Server unpacks requests
		req.Options = dns.MsgOptionUnpackQuestion
		if err := req.Unpack(); err != nil {
			t.SkipNow()
		}

		upstreamResp := &dns.Msg{Data: bytes.Clone(respBytes)}
		upstreamResp.Options = dns.MsgOptionUnpack
		if err := upstreamResp.Unpack(); err != nil {
			t.SkipNow()
		}
		upstreamRespIPs := respIPSnapshot(upstreamResp)

		upstream := "tcp"
		if udpUpstream {
			upstream = "udp"
		}
		w.Reset(upstream)
		sender.Prepare(upstream, true, true, upstreamResp, nil)
		me.Clear()

		filter.permissiveMode = permissiveMode
		filter.handleRequest(t.Context(), logger, w, req)
		t.Cleanup(func() {
			for _, sf := range filter.subFilters {
				sf.allowedTargets.Clear()
			}
		})

		if !sender.called && me.Len() != 0 {
			t.Fatalf("no response sent but %d IPs allowed", me.Len())
		}

		resp, err := w.Response()
		if err != nil {
			t.Fatal(err)
		}

		if !resp.Response {
			t.Fatal("response doesn't have response bit set")
		}
		if !resp.RecursionAvailable {
			t.Fatal("response doesn't have recursion available bit set")
		}
		if resp.Authoritative || resp.Zero || resp.AuthenticatedData || resp.Security || resp.CompactAnswers || resp.Delegation {
			t.Fatal("response has superfluous bit set")
		}
		if req.RecursionDesired != resp.RecursionDesired {
			t.Fatalf("request and response recursion desired does not match: want %t got %t", req.RecursionDesired, resp.RecursionDesired)
		}
		if !permissiveMode && req.Opcode != resp.Opcode {
			t.Fatalf("request and response opcode does not match: want %d got %d", req.Opcode, resp.Opcode)
		}

		if !sender.called {
			// if the request was never forwarded upstream we should never
			// receive a successful response and no answers or authorities
			// should be set
			if rc := resp.Rcode; rc != dns.RcodeFormatError && rc != dns.RcodeServerFailure && rc != dns.RcodeRefused {
				t.Fatalf("unexpected rcode in response sent without upstream hit: %d", rc)
			}
			if len(resp.Answer) > 0 || len(resp.Ns) > 0 {
				t.Fatal("unexpected answers and authorities in response without upstream hit")
			}
		}
		// if a response was received with a success rcode, only a few
		// rcodes should ever be returned
		if sender.called && upstreamResp.Rcode == dns.RcodeSuccess && !slices.Contains(returnedRcodes, resp.Rcode) {
			t.Fatalf("unexpected response rcode: %d", resp.Rcode)
		}

		// the request and response IDs and number of questions should
		// always match
		if resp.ID != req.ID {
			t.Fatalf("response ID does not match request ID: want %d got %d", req.ID, resp.ID)
		}
		if len(resp.Question) > 1 {
			t.Fatalf("response has more than 1 question: %d", len(resp.Question))
		}

		if len(req.Question) > 0 && len(resp.Question) > 0 {
			reqQName := req.Question[0].Header().Name
			respQName := resp.Question[0].Header().Name
			// responses over UDP should always have the same question name
			// with the same casing
			if udpUpstream && respQName != reqQName {
				t.Fatalf("UDP response question name does not match request question name: want %s got %s", reqQName, respQName)
			}

			if !permissiveMode {
				lowerReqQName := utils.AsciiLower(reqQName)
				lowerRespQName := utils.AsciiLower(respQName)
				// the response question name should always match the
				// request question name; if the upstream request is
				// allowed or not, the response should have the question
				// portion copied from the request
				if lowerReqQName != lowerRespQName {
					t.Fatalf("response question name does not case insensitively match request question name: want %s got %s", lowerReqQName, lowerRespQName)
				}
				if resp.Rcode == dns.RcodeSuccess && len(upstreamResp.Question) > 0 {
					lowerUpstreamRespQName := utils.AsciiLower(upstreamResp.Question[0].Header().Name)
					// if the upstream response was allowed the question
					// name should match the original request
					if lowerReqQName != lowerUpstreamRespQName {
						t.Fatalf("upstream response question name does not case insensitively match request question name: want %s got %s", lowerReqQName, lowerUpstreamRespQName)
					}
				}
			}
		}

		// responses over TCP should never be truncated
		if !udpUpstream && !upstreamResp.Truncated && resp.Truncated {
			t.Fatal("unexpected truncated response over TCP")
		}
		// pseudo and additional records should always be stripped out
		if len(resp.Pseudo) > 0 {
			t.Fatalf("unexpected pseudo records in response: %d", len(resp.Pseudo))
		}
		if len(resp.Extra) > 0 {
			t.Fatalf("unexpected extra records in response: %d", len(resp.Extra))
		}
		// authority records should be stripped from successful responses
		// with answers, otherwise only SOAs may remain
		if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 && len(resp.Ns) > 0 {
			t.Fatalf("unexpected authority records in response: %d", len(resp.Ns))
		}
		for _, rr := range resp.Ns {
			if _, ok := rr.(*dns.SOA); !ok {
				t.Fatalf("unexpected non-SOA authority record in response: %s", rr)
			}
		}
		// answer records should only be in responses when the response
		// has a success rcode, otherwise they should be stripped out
		if resp.Rcode != dns.RcodeSuccess && len(resp.Answer) > 0 {
			t.Fatalf("unexpected answer records in response: %d", len(resp.Answer))
		}

		// the response is passed through even when it isn't validated
		// in permissive mode so we can't assert anything about the answers
		if !filter.permissiveMode && resp.Rcode == dns.RcodeSuccess {
			if len(resp.Answer) != len(upstreamResp.Answer) {
				t.Fatalf("response has %d answers, expected %d", len(resp.Answer), len(upstreamResp.Answer))
			}
			for i, rr := range resp.Answer {
				rr.Header().TTL = 0
				if !dns.Equal(rr, upstreamResp.Answer[i]) {
					t.Fatalf("response answer %d does not match expected answer: want %+v got %+v", i, rr, upstreamResp.Answer[i])
				}
			}
		}

		// if the response has a non-success rcode, no IPs should be allowed
		var respIPs map[netip.Addr]struct{}
		// all IPs should be allowed in permissive mode unless they were
		// rejected by CIDR filtering
		if resp.Rcode == dns.RcodeSuccess || filter.permissiveMode {
			respIPs = respIPSnapshot(resp)
		}
		allowedIPs := me.Snapshot()
		if !filter.permissiveMode && len(respIPs) != me.Len() {
			t.Fatalf("wrong number of allowed IPs: want %d got %d", len(respIPs), me.Len())
		}

		// all IPs that were in the response to the client should be allowed
		for ip := range respIPs {
			if _, ok := allowedIPs[ip]; !ok {
				t.Errorf("IP %s in client response is not allowed", ip)
			}
		}
		// all IPs that were allowed should be in the original response
		for ip := range allowedIPs {
			if _, ok := upstreamRespIPs[ip]; !ok {
				t.Errorf("allowed IP %s is not in the response", ip)
			}
		}
	})
}

func respIPSnapshot(resp *dns.Msg) map[netip.Addr]struct{} {
	out := make(map[netip.Addr]struct{}, len(resp.Answer))
	for _, rr := range resp.Answer {
		switch ans := rr.(type) {
		case *dns.A:
			out[ans.Addr] = struct{}{}
		case *dns.AAAA:
			out[ans.Addr] = struct{}{}
		default:
		}
	}

	return out
}
