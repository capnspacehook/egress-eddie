package egresseddie

import (
	"bytes"
	"errors"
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
			Name:       "fuzz",
			ListenPort: 53,
			Options: Options{
				MinTTL:           new(30 * time.Second),
				MaxTTL:           new(24 * time.Hour),
				DisallowedAction: "refusedRcode",
			},
			SubFilterOptions: SubFilterOptions{
				AllowedDomains: []string{allowedDomain, "bar", "baz.barf", "*.domain.org", "num[2-7].bers.lab"},
				AllowedTargets: []string{allowedTarget},
			},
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

		resp := &dns.Msg{Data: bytes.Clone(respBytes)}
		resp.Options = dns.MsgOptionUnpack
		if err := resp.Unpack(); err != nil {
			t.SkipNow()
		}
		respIPs := respIPSnapshot(resp)

		upstream := "tcp"
		if udpUpstream {
			upstream = "udp"
		}
		w.Reset(upstream)
		sender.Prepare(upstream, true, true, resp, nil)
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

		sentResp, err := w.Response()
		if err != nil {
			// TODO: make all errors here fatal after more upstream
			// miekg/dns roundtrip bugs are fixed
			if filter.permissiveMode && errors.Is(err, ErrRoundTrip) {
				t.SkipNow()
			}
			t.Fatal(err)
		}

		// if the request was never forwarded upstream we should never
		// receive a successful response
		if !sender.called && sentResp.Rcode == dns.RcodeSuccess {
			t.Fatal("unexpected success response sent without upstream hit")
		}
		// if a response was received with a success rcode, only a few
		// rcodes should ever be returned
		if sender.called && resp.Rcode == dns.RcodeSuccess && !slices.Contains(returnedRcodes, sentResp.Rcode) {
			t.Fatalf("unexpected response rcode: %d", sentResp.Rcode)
		}

		// the request and response IDs and number of questions should
		// always match
		if sentResp.ID != req.ID {
			t.Fatalf("response ID does not match request ID: want %d got %d", req.ID, sentResp.ID)
		}
		if len(sentResp.Question) > 1 {
			t.Fatalf("response has more than 1 question: %d", len(sentResp.Question))
		}
		// responses over UDP should always have the same question name
		// with the same casing
		if udpUpstream && len(req.Question) > 0 && len(sentResp.Question) > 0 {
			respQName := sentResp.Question[0].Header().Name
			reqQName := req.Question[0].Header().Name
			if respQName != reqQName {
				t.Fatalf("response question name does not match request question name: want %s got %s", reqQName, respQName)
			}
		}

		// responses over TCP should never be truncated
		if !udpUpstream && !resp.Truncated && sentResp.Truncated {
			t.Fatal("unexpected truncated response over TCP")
		}
		// pseudo and additional records should always be stripped out
		if len(sentResp.Pseudo) > 0 {
			t.Fatalf("unexpected pseudo records in response: %d", len(sentResp.Pseudo))
		}
		if len(sentResp.Extra) > 0 {
			t.Fatalf("unexpected extra records in response: %d", len(sentResp.Extra))
		}
		// authority records should only be in responses when the
		// response has a non success rcode, otherwise they should
		// be stripped out
		if sentResp.Rcode == dns.RcodeSuccess && len(sentResp.Ns) > 0 {
			t.Fatalf("unexpected authority records in response: %d", len(sentResp.Ns))
		}
		// answer records should only be in responses when the response
		// has a success rcode, otherwise they should be stripped out
		if sentResp.Rcode != dns.RcodeSuccess && len(sentResp.Answer) > 0 {
			t.Fatalf("unexpected answer records in response: %d", len(sentResp.Answer))
		}

		// the response is passed through even when it isn't validated
		// in permissive mode so we can't assert anything about the answers
		if !filter.permissiveMode && sentResp.Rcode == dns.RcodeSuccess {
			if len(sentResp.Answer) != len(resp.Answer) {
				t.Fatalf("response has %d answers, expected %d", len(sentResp.Answer), len(resp.Answer))
			}
			for i, rr := range sentResp.Answer {
				rr.Header().TTL = 0
				if !dns.Equal(rr, resp.Answer[i]) {
					t.Fatalf("response answer %d does not match expected answer: want %+v got %+v", i, rr, resp.Answer[i])
				}
			}
		}

		// if the response has a non-success rcode, no IPs should be allowed
		var sentRespIPs map[netip.Addr]struct{}
		// all IPs should be allowed in permissive mode unless they were
		// rejected by CIDR filtering
		if sentResp.Rcode == dns.RcodeSuccess || filter.permissiveMode {
			sentRespIPs = respIPSnapshot(sentResp)
		}
		allowedIPs := me.Snapshot()
		if !filter.permissiveMode && len(sentRespIPs) != me.Len() {
			t.Fatalf("wrong number of allowed IPs: want %d got %d", len(sentRespIPs), me.Len())
		}

		// all IPs that were in the response to the client should be allowed
		for ip := range sentRespIPs {
			if _, ok := allowedIPs[ip]; !ok {
				t.Errorf("IP %s in client response is not allowed", ip)
			}
		}
		// all IPs that were allowed should be in the original response
		for ip := range allowedIPs {
			if _, ok := respIPs[ip]; !ok {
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
