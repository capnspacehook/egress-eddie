package egresseddie

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
	"github.com/capnspacehook/glob"
	"github.com/matryer/is"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"pgregory.net/rapid"

	"github.com/capnspacehook/egress-eddie/timedcache"
)

func TestDomainAllowed(t *testing.T) {
	t.Parallel()

	rapid.Check(t, testDomainAllowed)
}

func FuzzDomainAllowed(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(testDomainAllowed))
}

func testDomainAllowed(t *rapid.T) {
	allowedDomain := GenDomainName().Draw(t, "allowedDomain")
	label := GenLabel().Draw(t, "label")

	equal := strings.EqualFold(label, allowedDomain)
	lastDotIdx := strings.LastIndexByte(allowedDomain, '.')
	var lastLabelEqual bool
	if lastDotIdx != -1 && len(allowedDomain) > lastDotIdx+1 {
		lastLabelEqual = strings.EqualFold(allowedDomain[lastDotIdx+1:], label)
	}

	lowerAllowedDomain := strings.ToLower(allowedDomain)
	matcher, err := createDomainMatcher(lowerAllowedDomain)
	if err != nil {
		t.Fatal(err)
	}
	subPattern := "*." + lowerAllowedDomain
	subMatcher, err := createDomainMatcher(subPattern)
	if err != nil {
		t.Fatal(err)
	}

	f := &filter{
		opts: &FilterOptions{
			allowedDomainMatchers: []glob.Glob{matcher, subMatcher},
		},
		logger: zap.NewNop(),

		allowedTargets: timedcache.New[string, struct{}](zap.NewNop()),
	}

	if !domainAllowed(t, f, strings.ToLower(allowedDomain)) {
		t.Fatal("lowercased allowed domain should be allowed")
	}
	if !domainAllowed(t, f, strings.ToUpper(allowedDomain)) {
		t.Fatal("uppercased allowed domain should be allowed")
	}

	if !domainAllowed(t, f, allowedDomain) {
		t.Fatal("allowed domain should be allowed")
	}
	if domainAllowed(t, f, "."+allowedDomain) {
		t.Fatal("allowed domain with leading dot should not be allowed")
	}
	newDomain := label + "." + allowedDomain
	if !domainAllowed(t, f, newDomain) {
		t.Fatal("subdomain of allowed domain should be allowed")
	}
	if !domainAllowed(t, f, strings.ToLower(newDomain)) {
		t.Fatal("lowercased subdomain of allowed domain should be allowed")
	}
	if !domainAllowed(t, f, strings.ToUpper(newDomain)) {
		t.Fatal("uppercased subdomain of allowed domain should be allowed")
	}

	if domainAllowed(t, f, label+allowedDomain) {
		t.Fatal("random string prepended to allowed domain should not be allowed")
	}
	if domainAllowed(t, f, allowedDomain+label) {
		t.Fatal("random string concatenated to allowed domain should not be allowed")
	}
	if domainAllowed(t, f, label+allowedDomain+label) {
		t.Fatal("random string surrounding allowed domain should not be allowed")
	}

	if !equal && !lastLabelEqual {
		if domainAllowed(t, f, allowedDomain+"."+label) {
			t.Fatal("random label concatenated to allowed domain should not be allowed")
		}
		if domainAllowed(t, f, label+"."+allowedDomain+"."+label) {
			t.Fatal("random label surrounding allowed domain should not be allowed")
		}
	}
	if equal && !domainAllowed(t, f, label) {
		t.Fatal("label equal to allowed domain should be allowed")
	}
}

func domainAllowed(t *rapid.T, f *filter, domain string) bool {
	t.Helper()

	ok, err := f.domainAllowed(domain)
	if err != nil {
		t.Log(err)
	}
	return ok
}

var answerIP = netip.MustParseAddr("93.184.216.34")

// exchangeWant is what one mode should make of an exchange: the response the
// client ends up with, whether the request ever reached upstream, how many IPs
// were programmed, and how the rejection was logged. An empty logMsg means the
// exchange must not be logged as a rejection at all.
type exchangeWant struct {
	rcode      uint16
	answers    int
	forwarded  bool
	allowedIPs int
	logMsg     string
	// reasons are substrings of the reasons that must be logged, one per
	// reason and in the order they're logged (sorted and de-duplicated).
	reasons []string
}

// TestPermissiveMode asserts both halves of what permissive mode does: a
// rejected exchange is logged with every rule it broke rather than just the
// first, and the client and the nftables sets are left as if it had been
// allowed - while a malformed message is still stopped dead.
func TestPermissiveMode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		req        func() *dns.Msg
		resp       func() *dns.Msg
		enforcing  exchangeWant
		permissive exchangeWant
	}{
		{
			name: "disallowed domain",
			req:  func() *dns.Msg { return dns.NewMsg(disallowedDomain, dns.TypeA) },
			resp: func() *dns.Msg { return reply(disallowedDomain, dns.TypeA, answerRR(disallowedDomain)) },
			enforcing: exchangeWant{
				rcode:   dns.RcodeRefused,
				logMsg:  "request rejected",
				reasons: []string{`domain name "` + disallowedDomain},
			},
			// The request is forwarded and the upstream response is handed
			// back untouched, so the answer's IP is allowed as well; the
			// answer's owner name is rejected on the way through, giving a
			// second reason the enforcing run never gets far enough to see.
			permissive: exchangeWant{
				rcode:      dns.RcodeSuccess,
				answers:    1,
				forwarded:  true,
				allowedIPs: 1,
				logMsg:     "response rejected",
				reasons: []string{
					`domain name "` + disallowedDomain,
					`owner domain name "` + disallowedDomain,
				},
			},
		},
		{
			// Permissive mode is not permission to parse a broken message:
			// errorGate.stop returns true for errMalformed in either mode, so
			// the request is dropped before it's forwarded and the client is
			// told the message was malformed.
			name: "malformed request",
			req: func() *dns.Msg {
				req := dns.NewMsg(allowedDomain, dns.TypeA)
				req.Response = true
				return req
			},
			resp: func() *dns.Msg { return reply(allowedDomain, dns.TypeA, answerRR(allowedDomain)) },
			enforcing: exchangeWant{
				rcode:   dns.RcodeFormatError,
				logMsg:  "request rejected",
				reasons: []string{"response sent as request"},
			},
			permissive: exchangeWant{
				rcode:   dns.RcodeFormatError,
				logMsg:  "request rejected",
				reasons: []string{"response sent as request"},
			},
		},
		{
			// Three independent violations: an additional record, a question
			// type that isn't allowed, and a disallowed domain.
			name: "several violations",
			req: func() *dns.Msg {
				req := dns.NewMsg(disallowedDomain, dns.TypeTXT)
				req.Extra = []dns.RR{&dns.TXT{
					Hdr: dns.Header{Name: dnsutil.Fqdn(disallowedDomain), Class: dns.ClassINET, TTL: 300},
					TXT: rdata.TXT{Txt: []string{"v=spf1"}},
				}}
				return req
			},
			resp: func() *dns.Msg { return reply(disallowedDomain, dns.TypeTXT) },
			enforcing: exchangeWant{
				rcode:   dns.RcodeRefused,
				logMsg:  "request rejected",
				reasons: []string{"additional records present in request"},
			},
			permissive: exchangeWant{
				rcode:     dns.RcodeSuccess,
				forwarded: true,
				logMsg:    "response rejected",
				reasons: []string{
					"additional records present in request",
					`domain name "` + disallowedDomain,
					"question type txt is not allowed",
				},
			},
		},
		{
			// An exchange that breaks no rules must be handled identically in
			// both modes.
			name: "allowed domain",
			req:  func() *dns.Msg { return dns.NewMsg(allowedDomain, dns.TypeA) },
			resp: func() *dns.Msg { return reply(allowedDomain, dns.TypeA, answerRR(allowedDomain)) },
			enforcing: exchangeWant{
				rcode:      dns.RcodeSuccess,
				answers:    1,
				forwarded:  true,
				allowedIPs: 1,
			},
			permissive: exchangeWant{
				rcode:      dns.RcodeSuccess,
				answers:    1,
				forwarded:  true,
				allowedIPs: 1,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			for _, permissive := range []bool{false, true} {
				mode, want := "enforcing", tt.enforcing
				if permissive {
					mode, want = "permissive", tt.permissive
				}

				t.Run(mode, func(t *testing.T) {
					t.Parallel()

					is := is.New(t)

					f, me, sender, logs := newFilter(t, permissive)
					// The upstream transport is neither UDP nor TCP so the
					// question name is never 0x20 randomized, keeping the
					// generated response comparable to the request.
					sender.prepare("mock", true, true, tt.resp(), nil)

					var w mockResponseWriter
					w.reset("tcp")
					f.handleRequest(t.Context(), f.logger, &w, tt.req())

					resp, err := w.response()
					is.NoErr(err)
					is.Equal(want.rcode, resp.Rcode)         // response rcode
					is.Equal(want.answers, len(resp.Answer)) // answers returned to the client
					is.Equal(want.forwarded, sender.called)  // request forwarded upstream
					is.Equal(want.allowedIPs, me.len())      // IPs programmed by the enforcer

					entries := logs.FilterMessage("request rejected").All()
					entries = append(entries, logs.FilterMessage("response rejected").All()...)
					if want.logMsg == "" {
						is.Equal(0, len(entries)) // rejections logged
						return
					}

					is.Equal(1, len(entries)) // rejections logged
					entry := entries[0]
					is.Equal(want.logMsg, entry.Message)                      // rejection message
					is.Equal("permissive", entry.ContextMap()["filter.name"]) // filter the rejection is attributed to

					reasons := rejectionReasons(t, entry)
					is.Equal(len(want.reasons), len(reasons)) // reasons logged
					for i, wantReason := range want.reasons {
						is.True(strings.Contains(reasons[i], wantReason)) // reason text
					}
				})
			}
		})
	}
}

// newFilter builds a filter in permissive or enforcing mode that rejects with
// REFUSED, along with the enforcer and upstream sender it was wired to and an
// observer holding everything it logs.
func newFilter(t *testing.T, permissive bool) (*filter, *mockEnforcer, *mockSender, *observer.ObservedLogs) {
	t.Helper()

	is := is.New(t)

	me := newMockEnforcer()
	sender := &mockSender{}
	config := &Config{
		TableName: "egress-eddie",
		Filters: []FilterOptions{{
			Name:             "permissive",
			ListenPort:       53, // unused but set to satisfy checkConfig
			MinTTL:           new(30 * time.Second),
			MaxTTL:           new(24 * time.Hour),
			DisallowedAction: "refusedRcode",
			AllowedDomains:   []string{allowedDomain},
			AllowedTargets:   []string{allowedTarget},
		}},
		sender:          sender,
		enforcerCreator: func(*FilterOptions) (enforcer, error) { return me, nil },
	}
	is.NoErr(checkConfig(config))

	core, logs := observer.New(zap.InfoLevel)
	servers, err := createServers(zap.New(core), config, permissive, false)
	is.NoErr(err)
	t.Cleanup(func() { closeServers(servers) })

	return &servers[0].filter, me, sender, logs
}

// rejectionReasons pulls the reasons off a rejection log entry. Egress Eddie
// logs a lone reason as a string and several as an array, which is exactly
// what ee-configgen reads back out of the JSON logs.
func rejectionReasons(t *testing.T, entry observer.LoggedEntry) []string {
	t.Helper()

	fields := entry.ContextMap()
	if reason, ok := fields["reason"].(string); ok {
		return []string{reason}
	}

	switch reasons := fields["reasons"].(type) {
	case []string:
		return reasons
	case []any:
		out := make([]string, len(reasons))
		for i, reason := range reasons {
			s, ok := reason.(string)
			if !ok {
				t.Fatalf("reason %d is a %T, not a string", i, reason)
			}
			out[i] = s
		}
		return out
	default:
		t.Fatalf("log entry %q has no reasons: %v", entry.Message, fields)
		return nil
	}
}

func reply(name string, qtype uint16, answers ...dns.RR) *dns.Msg {
	resp := dns.NewMsg(name, qtype)
	resp.Response = true
	resp.Answer = answers

	return resp
}

func answerRR(name string) dns.RR {
	return &dns.A{
		Hdr: dns.Header{Name: dnsutil.Fqdn(name), Class: dns.ClassINET, TTL: 300},
		A:   rdata.A{Addr: answerIP},
	}
}
