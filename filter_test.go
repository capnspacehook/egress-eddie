package egresseddie

import (
	"net/netip"
	"slices"
	"strconv"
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
	"github.com/capnspacehook/egress-eddie/utils"
)

var answerIP = netip.MustParseAddr("93.184.216.34")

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

	f := &Filter{
		subFilters: []subFilter{{
			opts: &SubFilterOptions{
				allowedDomainMatchers: []glob.Glob{matcher, subMatcher},
			},
			allowedTargets: timedcache.New[string, struct{}](zap.NewNop()),
		}},
		logger: zap.NewNop(),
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

func domainAllowed(t *rapid.T, f *Filter, domain string) bool {
	t.Helper()

	ok, err := f.domainAllowed(domain, matchAllSubfilters)
	if err != nil {
		t.Log(err)
	}
	return ok.any()
}

func TestAnswerHandling(t *testing.T) {
	t.Parallel()

	rapid.Check(t, testAnswerHandling)
}

func testAnswerHandling(t *rapid.T) {
	logger := newTestLogger(t)

	me := NewMockEnforcer(logger)
	sender := &MockSender{}

	numSubFilters := rapid.IntRange(2, 5).Draw(t, "numSubFilters")
	subOpts := make([]SubFilterOptions, numSubFilters)
	for i := range numSubFilters {
		subOpts[i] = SubFilterOptions{
			Name:       strconv.Itoa(i),
			AllowedRRs: drawAllowedRRs(t),
		}
		// ensure at least one subfilter is not allowing all domains
		if i != 0 && rapid.IntRange(0, 4).Draw(t, "allowAllDomains") == 0 {
			subOpts[i].AllowAllDomains = true
			continue
		}

		numAllowedDomains := rapid.IntRange(1, 5).Draw(t, "numAllowedDomains")
		subOpts[i].AllowedDomains = make([]string, numAllowedDomains)
		for j := range numAllowedDomains {
			subOpts[i].AllowedDomains[j] = drawAllowedName(t, i, subOpts[i].AllowedDomains, subOpts, false)
		}
		numAllowedTargets := rapid.IntRange(1, 5).Draw(t, "numAllowedTargets")
		subOpts[i].AllowedTargets = make([]string, numAllowedTargets)
		for j := range numAllowedTargets {
			subOpts[i].AllowedTargets[j] = drawAllowedName(t, i, subOpts[i].AllowedTargets, subOpts, true)
		}
	}

	config := &Config{
		TableName: "egress-eddie",
		Filters: []FilterOptions{{
			Name:             "test",
			ListenPort:       53, // unused but set to satisfy checkConfig
			MinTTL:           new(30 * time.Second),
			MaxTTL:           new(24 * time.Hour),
			DisallowedAction: "refusedRcode",
			// allow all IP addresses in answers
			AllowedAnswerCIDRs: []netip.Prefix{
				netip.MustParsePrefix("0.0.0.0/0"),
				netip.MustParsePrefix("::/0"),
			},
			SubFilters: subOpts,
		}},
		sender:          sender,
		enforcerCreator: func(name string, logger *zap.Logger) Enforcer { return me },
	}
	if err := checkConfig(config); err != nil {
		t.Fatalf("checking config: %v", err)
	}
	permissive := rapid.Bool().Draw(t, "permissive")

	filters, err := CreateFilters(logger, config, permissive, false)
	if err != nil {
		t.Fatalf("creating filters: %v", err)
	}
	t.Cleanup(func() { CloseFilters(filters) })
	f := filters[0]

	var req *dns.Msg
	qType := rapid.SampledFrom(possibleRRTypes).Draw(t, "qType")
	if rapid.IntRange(0, 9).Draw(t, "reqMatches") != 0 {
		sf := rapid.SampledFrom(subOpts).Filter(func(sfo SubFilterOptions) bool {
			return !sfo.AllowAllDomains
		}).Draw(t, "subFilter")
		domain := rapid.SampledFrom(sf.AllowedDomains).Draw(t, "domain")
		req = dns.NewMsg(domain, qType)
	} else {
		req = dns.NewMsg(GenDomainName().Draw(t, "domain"), qType)
	}

	reqInfo, combinedReqRes, valReqErr := f.validateRequest(req)
	if valReqErr != nil && !expectedAnswerErr(valReqErr) {
		t.Fatalf("validating request: %v", valReqErr)
	}
	// enforcing or permissive mode should not affect whether a request
	// is approved or not
	f.permissiveMode = !permissive
	if _, _, diffModeErr := f.validateRequest(req); errsDisagree(valReqErr, diffModeErr) {
		t.Fatalf("validating request with different modes disagrees: %v != %v", valReqErr, diffModeErr)
	}
	f.permissiveMode = permissive

	resp, respIPs := drawResponse(t, req, subOpts)
	if *testDebugLogging {
		t.Logf("config:\n%s\n\nrequest:\n%s\n\nresponse:\n%s", config, req, resp)
	}

	t.Log("validating response with all subfilters")
	combinedIPs, _, valRespErr := f.validateResponse(reqInfo, resp, combinedReqRes, false)
	if valRespErr != nil && !expectedAnswerErr(valRespErr) {
		t.Fatalf("validating response: %v", valRespErr)
	}
	// if in enforcing mode the request was rejected the match result
	// matching no subfilters should cause any response to be rejected
	if !permissive && valReqErr != nil && valRespErr == nil && len(resp.Answer) > 0 {
		t.Fatalf("request was rejected but response was not; validateRequest returned %v", valReqErr)
	}

	// if the request was not rejected enforcing and permissive modes
	// should agree on whether the response should be allowed
	if valReqErr == nil {
		f.permissiveMode = !permissive
		_, _, diffModeErr := f.validateResponse(reqInfo, resp, combinedReqRes, false)
		if errsDisagree(valRespErr, diffModeErr) {
			t.Fatalf("validating response with different modes disagrees: %v != %v", valRespErr, diffModeErr)
		}
		f.permissiveMode = permissive
	}

	// all allowed IPs should be IPs in the response and only be allowed
	// by a subset of the subfilters that matched the request
	for ip, me := range combinedIPs {
		if !slices.Contains(respIPs, ip) {
			t.Errorf("allowed IP %s is not in the response", ip)
		}
		if me.ttl == 0 {
			t.Errorf("allowed IP %s has a zero TTL", ip)
		}
		for i := range subOpts {
			if me.res.get(i) && !combinedReqRes.get(i) {
				t.Errorf("IP %s is allowed by subfilter %d but not by the request", ip, i)
			}
			if !me.res.get(i) {
				continue
			}

			if ip.Is4() && !slices.Contains(subOpts[i].allowedRRTypes, dns.TypeA) {
				t.Errorf("IPv4 IP %s allowed by subfilter %d but A RRs are not allowed", ip, i)
			} else if ip.Is6() && !slices.Contains(subOpts[i].allowedRRTypes, dns.TypeAAAA) {
				t.Errorf("IPv6 IP %s allowed by subfilter %d but AAAA RRs are not allowed", ip, i)
			}
			if !slices.Contains(subOpts[i].allowedRRTypes, qType) {
				t.Errorf("IP %s allowed by subfilter %d but question type %s is not allowed",
					ip, i, rrTypeToString(qType))
			}
		}
	}

	// validate the response with each subfilter individually; the allowed
	// IPs of each subfilter should be a subset of what was allowed when
	// validated by all the subfilters combined, and validating with all
	// subfilters should never match an IP to a subfilter that the subfilter
	// won't by itself.
	subFilters := slices.Clone(f.subFilters)
	f.subFilters = f.subFilters[:1]
	for i := range subFilters {
		f.subFilters[0] = subFilters[i]

		reqInfo, reqRes, err := f.validateRequest(req)
		if err != nil && !expectedAnswerErr(err) {
			t.Fatalf("validating request: %v", err)
		}
		t.Logf("validating response with subfilter %d", i)
		ips, _, err := f.validateResponse(reqInfo, resp, reqRes, false)
		if err != nil && !expectedAnswerErr(err) {
			t.Fatalf("validating response: %v", err)
		}

		if permissive && len(ips) != len(combinedIPs) {
			// all IPs must be allowed in permissive mode
			t.Fatalf("permissive subfilter %d: allowed IPs doesn't match combined IPs: %d != %d", i, len(ips), len(combinedIPs))
		} else if !permissive && len(ips) > len(combinedIPs) {
			t.Fatalf("subfilter %d: more allowed IPs than combined IPs: %d > %d", i, len(ips), len(combinedIPs))
		}

		for ip, mi := range ips {
			combinedMi, ok := combinedIPs[ip]
			if !ok {
				t.Fatalf("allowed IP %s is not in combined IPs", ip)
			}
			if mi.ttl == 0 {
				t.Errorf("allowed IP %s has a zero TTL", ip)
			}
			if mi.res.get(0) && !combinedMi.res.get(i) {
				t.Errorf("subfilter %d: allowed IP %s is not allowed by combined IP", i, ip)
			}
			if !mi.res.get(0) && combinedMi.res.get(i) {
				t.Errorf("subfilter %d: IP %s allowed by combined but not solo", i, ip)
			}
		}
	}
}

// expectedAnswerErr reports whether err is an expected error that
// is the result of a domain name, RR type or SOA owner the config
// rejects; anything else is unexpected and should fail the test.
// TODO: return concrete error types so this can check for them instead
func expectedAnswerErr(err error) bool {
	for _, expected := range []string{
		"domain name ",
		"disallowed RR type ",
		"SOA owner name ",
	} {
		if strings.Contains(err.Error(), expected) {
			return true
		}
	}

	return false
}

func errsDisagree(err1, err2 error) bool {
	return (err1 == nil && err2 != nil) || (err1 != nil && err2 == nil)
}

func drawAllowedName(t *rapid.T, sfIdx int, allowedNames []string, subFilters []SubFilterOptions, target bool) string {
	t.Helper()

	filter := func(s string) bool {
		ok := !slices.Contains(allowedNames, s)
		if target && ok {
			return !slices.Contains(subFilters[sfIdx].AllowedDomains, s)
		}
		return ok
	}

	if sfIdx > 0 && rapid.Bool().Draw(t, "drawOverlappingName") {
		index := rapid.IntRange(0, sfIdx-1).Draw(t, "index")
		if !subFilters[index].AllowAllDomains {
			otherFilterAllowed := subFilters[index].AllowedDomains
			if target {
				otherFilterAllowed = subFilters[index].AllowedTargets
			}
			return rapid.SampledFrom(otherFilterAllowed).Filter(filter).Draw(t, "overlappingName")
		}
	}

	return GenLowerDomainName().Filter(filter).Draw(t, "allowedName")
}

func drawAllowedRRs(t *rapid.T) []string {
	numAllowedRRs := rapid.IntRange(1, 3).Draw(t, "numAllowedRRs")
	allowedRRTypes := make([]uint16, numAllowedRRs)
	for i := range numAllowedRRs {
		allowedRRTypes[i] = rapid.SampledFrom(possibleRRTypes).Filter(func(r uint16) bool {
			return !slices.Contains(allowedRRTypes, r)
		}).Draw(t, "rrType")
	}

	allowedRRs := make([]string, numAllowedRRs)
	for i, rrType := range allowedRRTypes {
		allowedRRs[i] = dns.TypeToString[rrType]
	}

	return allowedRRs
}

func drawResponse(t *rapid.T, req *dns.Msg, subFilters []SubFilterOptions) (*dns.Msg, []netip.Addr) {
	resp := dnsutil.SetReply(new(dns.Msg), req)
	var ips []netip.Addr

	numAnswers := rapid.IntRange(0, 5).Draw(t, "numAnswers")
	resp.Answer = make([]dns.RR, numAnswers)
	for i := range numAnswers {
		rrType := dns.RRToType(req.Question[0])
		if rapid.IntRange(0, 2).Draw(t, "useCNAME") == 0 {
			rrType = dns.TypeCNAME
		}
		rr := dns.TypeToRR[rrType]()
		rr.Header().Name = drawAnswerName(t, subFilters, false)
		rr.Header().TTL = rapid.Uint32Range(0, 100_000).Draw(t, "ttl")
		rr.Header().Class = dns.ClassINET

		switch ans := rr.(type) {
		case *dns.A:
			addr := GenIPv4Addr().Draw(t, "a")
			ans.A.Addr = addr
			ips = append(ips, addr)
		case *dns.AAAA:
			addr := GenIPv6Addr().Draw(t, "aaaa")
			ans.AAAA.Addr = addr
			ips = append(ips, addr)
		case *dns.CNAME:
			ans.CNAME.Target = drawAnswerName(t, subFilters, true)
		case *dns.SRV:
			ans.SRV.Target = drawAnswerName(t, subFilters, true)
		case *dns.HTTPS:
			ans.SVCB.SVCB = rdata.SVCB{Target: drawAnswerName(t, subFilters, true)}
		case *dns.SVCB:
			ans.SVCB.Target = drawAnswerName(t, subFilters, true)
		case *dns.NS:
		case *dns.SOA:
			ans.SOA.Ns = drawAnswerName(t, subFilters, true)
		case *dns.MX:
			ans.MX.Mx = drawAnswerName(t, subFilters, true)
		case *dns.TXT:
		default:
			t.Fatalf("unexpected RR type %T", ans)
		}

		resp.Answer[i] = rr
	}

	return resp, ips
}

func drawAnswerName(t *rapid.T, subFilters []SubFilterOptions, target bool) string {
	t.Helper()

	if rapid.Bool().Draw(t, "drawOverlappingName") {
		sf := rapid.SampledFrom(subFilters).Draw(t, "subFilter")
		if !sf.AllowAllDomains {
			allowedNames := sf.AllowedDomains
			if target && rapid.Bool().Draw(t, "allowedTarget") {
				allowedNames = sf.AllowedTargets
			}

			name := rapid.SampledFrom(allowedNames).Draw(t, "answerName")
			return dnsutil.Fqdn(name)
		}
	}

	name := GenLowerDomainName().Draw(t, "answerName")
	return dnsutil.Fqdn(name)
}

func TestSOA(t *testing.T) {
	const (
		upstream = "tcp"
		qname    = "my.example.com."
		minTTL   = 30
		maxTTL   = 24 * 60 * 60
	)

	// upstreamSOA returns SOA RDATA with every field set, so stripping
	// and passing through can be told apart
	upstreamSOA := func(minttl uint32) rdata.SOA {
		return rdata.SOA{
			Ns:      "ns1.example.com.",
			Mbox:    "hostmaster.example.com.",
			Serial:  12345,
			Refresh: 23456,
			Retry:   34567,
			Expire:  45678,
			Minttl:  minttl,
		}
	}

	strippedSOA := func(minttl uint32) rdata.SOA {
		return rdata.SOA{
			Ns:     ".",
			Mbox:   ".",
			Minttl: minttl,
		}
	}
	newSOA := func(owner string, class uint16, ttl uint32, data rdata.SOA) *dns.SOA {
		return &dns.SOA{
			Hdr: dns.Header{Name: owner, Class: class, TTL: ttl},
			SOA: data,
		}
	}

	authorities := func() []dns.RR {
		return []dns.RR{
			newSOA(qname, dns.ClassINET, 0, upstreamSOA(56789)),
			newSOA("example.com.", dns.ClassINET, 100000, upstreamSOA(5)),
			newSOA("other.net.", dns.ClassINET, 300, upstreamSOA(300)),
			newSOA("example.com.", dns.ClassCHAOS, 300, upstreamSOA(300)),
			&dns.NS{
				Hdr: dns.Header{Name: "example.com.", Class: dns.ClassINET, TTL: 300},
				NS:  rdata.NS{Ns: "ns1.example.com."},
			},
		}
	}
	strippedAuthorities := func() []dns.RR {
		return []dns.RR{
			newSOA(qname, dns.ClassINET, minTTL, strippedSOA(56789)),
			newSOA("example.com.", dns.ClassINET, maxTTL, strippedSOA(minTTL)),
		}
	}

	newOpts := func(allowedRRs ...string) FilterOptions {
		return FilterOptions{
			Name:             "test",
			ListenPort:       53,
			MinTTL:           new(minTTL * time.Second),
			MaxTTL:           new(maxTTL * time.Second),
			DisallowedAction: "refusedRcode",
			AllowedDomains:   []string{"*.example.com", "example.com"},
			AllowedRRs:       allowedRRs,
		}
	}

	logger := newTestLogger(t)

	me := NewMockEnforcer(logger)
	sender := &MockSender{}

	tests := []struct {
		name        string
		opts        FilterOptions
		qtype       uint16
		rcode       uint16
		answers     []dns.RR
		authorities []dns.RR
		wantAnswers []dns.RR
		wantNs      []dns.RR
	}{
		{
			name:        "NODATA keeps ancestor SOAs stripped",
			opts:        newOpts("aaaa"),
			qtype:       dns.TypeAAAA,
			rcode:       dns.RcodeSuccess,
			authorities: authorities(),
			wantNs:      strippedAuthorities(),
		},
		{
			name:        "NODATA for SOA query keeps ancestor SOAs stripped",
			opts:        newOpts("soa"),
			qtype:       dns.TypeSOA,
			rcode:       dns.RcodeSuccess,
			authorities: authorities(),
			wantNs:      strippedAuthorities(),
		},
		{
			name:        "NXDOMAIN keeps ancestor SOAs stripped",
			opts:        newOpts("aaaa"),
			qtype:       dns.TypeAAAA,
			rcode:       dns.RcodeNameError,
			authorities: authorities(),
			wantNs:      strippedAuthorities(),
		},
		{
			name:  "SOA answer kept and authorities removed",
			opts:  newOpts("soa"),
			qtype: dns.TypeSOA,
			rcode: dns.RcodeSuccess,
			answers: []dns.RR{
				newSOA(qname, dns.ClassINET, 0, upstreamSOA(5)),
			},
			authorities: authorities(),
			wantAnswers: []dns.RR{
				// every field is passed through unchanged except
				// the TTL and MINIMUM, which are clamped
				newSOA(qname, dns.ClassINET, minTTL, upstreamSOA(minTTL)),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			is := is.New(t)

			config := &Config{
				TableName:       "egress-eddie",
				Filters:         []FilterOptions{tt.opts},
				sender:          sender,
				enforcerCreator: func(name string, logger *zap.Logger) Enforcer { return me },
			}
			if err := checkConfig(config); err != nil {
				t.Fatalf("checking config: %v", err)
			}

			filters, err := CreateFilters(logger, config, false, *testDebugLogging)
			if err != nil {
				t.Fatalf("creating servers: %v", err)
			}
			t.Cleanup(func() { CloseFilters(filters) })

			filter := filters[0]
			w := NewMockResponseWriter("mock")

			req := dns.NewMsg(qname, tt.qtype)
			upstreamResp := utils.DeepCloneMsg(req)
			dnsutil.SetReply(upstreamResp, req)
			upstreamResp.Rcode = tt.rcode
			upstreamResp.Answer = tt.answers
			upstreamResp.Ns = tt.authorities

			w.Reset(upstream)
			sender.Prepare(upstream, true, true, upstreamResp, nil)
			me.Clear()

			filter.handleRequest(t.Context(), logger, w, req)
			t.Cleanup(func() {
				for _, sf := range filter.subFilters {
					sf.allowedTargets.Clear()
				}
			})

			resp, err := w.Response()
			if err != nil {
				t.Fatalf("getting response: %v", err)
			}

			is.Equal(resp.Rcode, tt.rcode)
			compareSOAs(is, resp.Answer, tt.wantAnswers)
			compareSOAs(is, resp.Ns, tt.wantNs)
		})
	}
}

func compareSOAs(is *is.I, got, want []dns.RR) {
	is.Helper()

	is.Equal(len(got), len(want))
	for i, rr := range got {
		soa, ok := rr.(*dns.SOA)
		is.True(ok)
		wantSOA, ok := want[i].(*dns.SOA)
		is.True(ok)

		is.Equal(soa.Hdr.Name, wantSOA.Hdr.Name)
		is.Equal(soa.Hdr.Class, wantSOA.Hdr.Class)
		is.Equal(soa.Hdr.TTL, wantSOA.Hdr.TTL)
		is.Equal(soa.SOA, wantSOA.SOA)
	}
}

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
					Txt: []string{"v=spf1"},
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
					"disallowed RR type txt for question",
					`domain name "` + disallowedDomain,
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
					sender.Prepare("mock", true, true, tt.resp(), nil)

					w := NewMockResponseWriter("tcp")
					f.handleRequest(t.Context(), f.logger, w, tt.req())

					resp, err := w.Response()
					is.NoErr(err)
					is.Equal(want.rcode, resp.Rcode)         // response rcode
					is.Equal(want.answers, len(resp.Answer)) // answers returned to the client
					is.Equal(want.forwarded, sender.called)  // request forwarded upstream
					is.Equal(want.allowedIPs, me.Len())      // IPs programmed by the enforcer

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
func newFilter(t *testing.T, permissive bool) (*Filter, *MockEnforcer, *MockSender, *observer.ObservedLogs) {
	t.Helper()

	is := is.New(t)

	me := NewMockEnforcer(zap.NewNop())
	sender := &MockSender{}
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
		enforcerCreator: func(name string, logger *zap.Logger) Enforcer { return me },
	}
	is.NoErr(checkConfig(config))

	core, logs := observer.New(zap.InfoLevel)
	filters, err := CreateFilters(zap.New(core), config, permissive, false)
	is.NoErr(err)
	t.Cleanup(func() { CloseFilters(filters) })

	return filters[0], me, sender, logs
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
		Hdr:  dns.Header{Name: dnsutil.Fqdn(name), Class: dns.ClassINET, TTL: 300},
		Addr: answerIP,
	}
}
