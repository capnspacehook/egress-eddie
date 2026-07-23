package egresseddie

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"go.uber.org/zap"
	"pgregory.net/rapid"
)

var debugLogging = flag.Bool("debug-log", false, "enable debug logging in tests")

func createLogger(t rapid.TB) *zap.Logger {
	t.Helper()

	if !*debugLogging {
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

		f.Add(reqBytes, respBytes, false)
		f.Add(reqBytes, respBytes, true)
	}

	logger := createLogger(f)

	me := newMockEnforcer()
	sender := &mockSender{}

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
		enforcerCreator: func(*FilterOptions) (enforcer, error) { return me, nil },
	}
	if err := checkConfig(config); err != nil {
		f.Fatalf("checking config: %v", err)
	}

	servers, err := createServers(logger, config, false, false)
	if err != nil {
		f.Fatalf("creating servers: %v", err)
	}
	f.Cleanup(func() { closeServers(servers) })

	filter := &servers[0].filter
	var w mockResponseWriter

	f.Fuzz(func(t *testing.T, reqBytes []byte, respBytes []byte, udpUpstream bool) {
		reqMsg := &dns.Msg{Data: reqBytes}
		reqMsg.Options = dns.MsgOptionUnpackQuestion
		if err := reqMsg.Unpack(); err != nil {
			t.SkipNow()
		}

		respMsg := &dns.Msg{Data: respBytes}
		respMsg.Options = dns.MsgOptionUnpack
		if err := respMsg.Unpack(); err != nil {
			t.SkipNow()
		}

		upstream := "tcp"
		if udpUpstream {
			upstream = "udp"
		}
		w.reset(upstream)
		sender.prepare(upstream, false, false, bogusResp)
		me.clear()

		filter.handleRequest(t.Context(), logger, &w, reqMsg)

		if !sender.called && me.len() != 0 {
			t.Fatalf("no response sent but %d IPs allowed", me.len())
		}

		resp, err := w.response()
		if err != nil {
			return
		}

		if !sender.called && resp.Rcode == dns.RcodeSuccess {
			t.Fatal("unexpected success response sent without upstream hit")
		}
		if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeFormatError && resp.Rcode != dns.RcodeRefused {
			t.Fatalf("unexpected response rcode: %d", resp.Rcode)
		}
		if resp.Rcode != dns.RcodeSuccess {
			return
		}

		var wantAllowedIPs int
		for _, rr := range resp.Answer {
			switch rr.(type) {
			case *dns.A:
				wantAllowedIPs++
			case *dns.AAAA:
				wantAllowedIPs++
			default:
			}

			if wantAllowedIPs != me.len() {
				t.Fatalf("wrong number of allowed IPs: want %d got %d", wantAllowedIPs, me.len())
			}
		}
	})
}
