package egresseddie

// NOTE: This file is mostly AI generated and was cleaned up and
// reviewed by a human.

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
	"go.uber.org/zap"
	"pgregory.net/rapid"
)

const (
	// In allowedDomains: a question / owner with this name is allowed.
	allowedDomain = "allowed.test"
	// In allowedTargets: legal only as an RR target, never as a question.
	allowedTarget = "target.test"
	// Not in any list: only ever reachable if accumulated as a target by a
	// prior accepted chain answer.
	chainDomainA = "chain-a.test"
	chainDomainB = "chain-b.test"
	// Never allowed by anything.
	disallowedDomain = "blocked.test"
)

// taggedName is a base domain (no _prefix labels) plus whether validDomainName
// accepts it.
type taggedName struct {
	name       string
	wellFormed bool
}

var (
	// Well-formed names. Config-list membership is by normalized value.
	wellFormedNames = []taggedName{
		{allowedDomain, true},
		{allowedTarget, true},
		{chainDomainA, true},
		{chainDomainB, true},
		{disallowedDomain, true},
	}
	// Malformed names that still survive miekg packing, so they reach the
	// filter and exercise the format-reject path in domainNameAllowed.
	malformedNames = []taggedName{
		{"-bad.test", false}, // label starts with a dash
		{"bad-.test", false}, // label ends with a dash
	}
	// nameValidity maps a normalized name to its known well-formedness, built
	// from the tagged pools. wellFormedName consults this instead of calling
	// validDomainName, keeping the oracle independent of the code under test.
	nameValidity = map[string]bool{}

	bogusResp = dns.NewMsg(disallowedDomain, dns.TypeTXT)
)

func init() {
	for _, n := range append(append([]taggedName{}, wellFormedNames...), malformedNames...) {
		nameValidity[norm(n.name)] = n.wellFormed
	}

	bogusResp.Response = true
	bogusResp.Answer = []dns.RR{&dns.TXT{Hdr: *bogusResp.Question[0].Header(), TXT: rdata.TXT{Txt: []string{"v=spf1"}}}}
}

func TestFilterProperties(t *testing.T) {
	t.Parallel()

	rapid.Check(t, testFilterState)
}

func FuzzFilterProperties(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(testFilterState))
}

func testFilterState(t *rapid.T) {
	logger := createLogger(t)

	// The disallowed action is drawn per run as refuse or nxdomain (never
	// drop), so a rejected exchange returns a concrete rcode instead of no
	// response at all.
	action := rapid.SampledFrom([]disallowedAction{refuseRcode, nxdomainRcode}).Draw(t, "action")

	// Answer-IP filtering CIDRs. Disallowed CIDRs that overlap an allowed one
	// are dropped so the config passes checkConfig's overlap check.
	allowedCIDRs, disallowedCIDRs := drawAnswerCIDRs(t)

	me := NewMockEnforcer()
	sender := &MockSender{}

	maxPossibleTTL := (24 * time.Hour) / time.Second
	minTTL := rapid.UintRange(1, uint(maxPossibleTTL)).Draw(t, "minTTL")
	maxTTL := rapid.UintRange(minTTL, uint(maxPossibleTTL)).Draw(t, "maxTTL")

	config := &Config{
		TableName: "egress-eddie",
		Filters: []FilterOptions{{
			Name: "prop",
			// listenPort must be non-zero to pass checkConfig; the servers are
			// never started so nothing is bound.
			ListenPort:       53,
			MinTTL:           new(time.Duration(minTTL) * time.Second),
			MaxTTL:           new(time.Duration(maxTTL) * time.Second),
			DisallowedAction: actionString(action),
			SubFilterOptions: SubFilterOptions{
				AllowedDomains: []string{allowedDomain},
				AllowedTargets: []string{allowedTarget},
			},
			AllowedAnswerCIDRs:    allowedCIDRs,
			DisallowedAnswerCIDRs: disallowedCIDRs,
		}},
		sender:          sender,
		enforcerCreator: func(name string, logger *zap.Logger) Enforcer { return me },
	}
	if err := checkConfig(config); err != nil {
		t.Fatalf("checking config: %v", err)
	}

	// Build the filter but never start the DNS filters; requests are handed
	// straight to handleRequest with a mock ResponseWriter.
	filters, err := CreateFilters(logger, config, false, *debugLogging)
	if err != nil {
		t.Fatalf("creating servers: %v", err)
	}
	t.Cleanup(func() { CloseFilters(filters) })

	f := filters[0]
	m := newModel(f.addrChecker, f.minTTLSecs, f.maxTTLSecs)
	w := NewMockResponseWriter("mock")

	t.Repeat(map[string]func(*rapid.T){
		"exchange": func(t *rapid.T) {
			exchange(t, logger, m, me, sender, w, f, action)
		},
	})
}

// exchange drives a single request/response exchange: it generates a request,
// hands it to handleRequest with a mock ResponseWriter (no real sockets), has
// the mock upstream return a generated response, and asserts the response
// rcode, whether the resolver was hit, and the enforcer / allowedTargets state
// all match the model.
func exchange(t *rapid.T, logger *zap.Logger, m *model, me *MockEnforcer, sender *MockSender, w *MockResponseWriter, f *Filter, action disallowedAction) {
	network := "udp"
	if rapid.Bool().Draw(t, "tcpClient") {
		network = "tcp"
	}
	upstream := rapid.SampledFrom([]string{"udp", "tcp", "mock"}).Draw(t, "upstreamTransport")
	// the filter only randomizes the request (0x20 + random ID) when the
	// request arrived over UDP and the upstream sender reports UDP.
	udpUpstream := network == "udp" && upstream == "udp"

	reqMsg := genRequestMsg(t)
	// The filter validates the request struct directly, so evaluate the oracle
	// against it before handleRequest mutates it (randomize/restore, packing).
	reaches, reqOc := m.requestOutcome(t, reqMsg)

	var genRcode uint16
	var expected outcome
	var wantNs []soaWant
	if reaches {
		respMsg := genResponseMsg(t, reqMsg)
		genRcode = respMsg.Rcode

		var mismatchID bool
		if rapid.IntRange(0, 4).Draw(t, "mismatchID") == 0 {
			mismatchID = true
		}
		var mismatchQName bool
		if udpUpstream && rapid.IntRange(0, 4).Draw(t, "mismatchQName") == 0 {
			mismatchQName = true
		}

		// Inject failures on both sides of the exchange: the upstream send and
		// the enforcer. Either one surfaces to the client as SERVFAIL.
		var sendErr error
		if rapid.IntRange(0, 9).Draw(t, "senderError") == 0 {
			sendErr = ErrUpstream
		}

		// Compute and apply the model against the answer and authority records
		// before the filter mutates them in place.
		respOc := m.responseOutcome(t, reqMsg, respMsg, mismatchID, mismatchQName, udpUpstream)
		accepted := respOc == outAccept && respMsg.Rcode == dns.RcodeSuccess

		// The enforcer is only called for an accepted response that carries
		// IPs, so only inject a failure there; injecting it anywhere else is
		// silently inert and would leave the failure path unexercised.
		enforcerFails := accepted && answersHaveIPs(respMsg.Answer) &&
			rapid.IntRange(0, 6).Draw(t, "enforcerError") == 0
		me.SetBeginErr(nil)
		if enforcerFails {
			me.SetBeginErr(ErrEnforcer)
		}

		switch {
		case sendErr != nil:
			expected = outServeFail
		case enforcerFails:
			// a failing enforcer records neither IPs nor targets
			expected = outServeFail
		default:
			if accepted {
				m.applyAnswers(respMsg.Answer)
			}
			if respOc == outAccept {
				wantNs = m.expectedAuthority(reqMsg, respMsg)
			}
			expected = respOc
		}

		sender.Prepare(upstream, !mismatchID, !mismatchQName, respMsg, sendErr)
	} else {
		// the resolver shouldn't be hit; give it a benign recipe just in case.
		me.SetBeginErr(nil)
		sender.Prepare(upstream, true, true, bogusResp, nil)
		expected = reqOc
	}

	w.Reset(upstream)
	f.handleRequest(t.Context(), logger, w, reqMsg)
	resp, err := w.Response()
	if err != nil {
		t.Fatal(err)
	}

	wantRcode := expectedRcode(expected, action)
	if wantRcode == dns.RcodeSuccess {
		wantRcode = genRcode
	}

	if resp.Rcode != wantRcode {
		t.Fatalf("rcode: want %s got %s", rcodeToString(wantRcode), rcodeToString(resp.Rcode))
	}
	if sender.called != reaches {
		t.Fatalf("resolver hit: want %t got %t", reaches, sender.called)
	}
	// an accepted response must always have its additional section stripped;
	// its authority section is emptied on success and reduced to sanitized SOA
	// records otherwise.
	if expected == outAccept {
		if len(resp.Extra) != 0 {
			t.Fatalf("accepted response not stripped: extra=%d", len(resp.Extra))
		}
		assertAuthority(t, wantNs, resp.Ns)
	}

	assertEnforcer(t, m, me)
	assertTargets(t, m, f)
}

func assertEnforcer(t *rapid.T, m *model, me *MockEnforcer) {
	got := me.Snapshot()
	if len(got) != len(m.allowedIPs) {
		t.Fatalf("enforcer IP count: want %d got %d", len(m.allowedIPs), len(got))
	}
	for ip, ttl := range m.allowedIPs {
		gotTTL, ok := got[ip]
		if !ok {
			t.Fatalf("enforcer missing IP %s", ip)
		}
		if gotTTL != ttl {
			t.Fatalf("enforcer TTL for %s: want %d got %d", ip, ttl, gotTTL)
		}
	}
}

// assertAuthority checks that the authority section returned to the client
// holds exactly the SOA records the model predicted, in order, with clamped
// TTLs and every covert-channel-capable field zeroed out.
func assertAuthority(t *rapid.T, want []soaWant, got []dns.RR) {
	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("authority record count: want %d got %d", len(want), len(got))
	}
	for i, w := range want {
		soa, ok := got[i].(*dns.SOA)
		if !ok {
			t.Fatalf("authority record %d is not an SOA: %T", i, got[i])
		}
		if !strings.EqualFold(soa.Hdr.Name, w.name) {
			t.Fatalf("authority record %d owner: want %q got %q", i, w.name, soa.Hdr.Name)
		}
		if soa.Hdr.TTL != w.ttl {
			t.Fatalf("authority record %d TTL: want %d got %d", i, w.ttl, soa.Hdr.TTL)
		}
		if soa.Minttl != w.minTTL {
			t.Fatalf("authority record %d minimum TTL: want %d got %d", i, w.minTTL, soa.Minttl)
		}
		if soa.Ns != "." || soa.Mbox != "." {
			t.Fatalf("authority record %d names not zeroed: ns=%q mbox=%q", i, soa.Ns, soa.Mbox)
		}
		if soa.Serial != 0 || soa.Refresh != 0 || soa.Retry != 0 || soa.Expire != 0 {
			t.Fatalf("authority record %d fields not zeroed: serial=%d refresh=%d retry=%d expire=%d",
				i, soa.Serial, soa.Refresh, soa.Retry, soa.Expire)
		}
	}
}

func assertTargets(t *rapid.T, m *model, f *Filter) {
	allowedTargets := f.subFilters[0].allowedTargets
	if got := allowedTargets.Len(); got != len(m.allowedTargets) {
		t.Fatalf("allowedTargets count: want %d got %d", len(m.allowedTargets), got)
	}
	for target := range m.allowedTargets {
		if !allowedTargets.Exists(target) {
			t.Fatalf("allowedTargets missing %q", target)
		}
	}
}

// --- harness helpers -------------------------------------------------------

func actionString(a disallowedAction) string {
	if a == nxdomainRcode {
		return "nxdomainRcode"
	}
	return "refusedRcode"
}

func drawAnswerCIDRs(t *rapid.T) (allowed, disallowed []netip.Prefix) {
	allowed = dedupPrefixes(drawPrefixes(t, "allowedCIDR"))
	for _, p := range dedupPrefixes(drawPrefixes(t, "disallowedCIDR")) {
		if !overlapsAny(p, allowed) {
			disallowed = append(disallowed, p)
		}
	}
	return allowed, disallowed
}

func drawPrefixes(t *rapid.T, label string) []netip.Prefix {
	n := rapid.IntRange(0, 3).Draw(t, label+"Count")
	out := make([]netip.Prefix, n)
	for i := range out {
		if rapid.Bool().Draw(t, label+"IPv6") {
			out[i] = GenIPv6Prefix().Draw(t, label+"V6")
		} else {
			out[i] = GenIPv4Prefix().Draw(t, label+"V4")
		}
	}
	return out
}

func dedupPrefixes(ps []netip.Prefix) []netip.Prefix {
	seen := make(map[netip.Prefix]bool, len(ps))
	out := ps[:0:0]
	for _, p := range ps {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// overlapsAny mirrors checkConfig's overlap check: a disallowed CIDR conflicts
// if an allowed CIDR equals it or contains its base address.
func overlapsAny(p netip.Prefix, allowed []netip.Prefix) bool {
	for _, a := range allowed {
		if a == p || a.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// --- request generation ----------------------------------------------------

// genRequestMsg builds a request *dns.Msg, occasionally malformed (no
// questions, reply flag, non-query opcode, answers/authority/additional records
// present) to exercise the request drop paths. handleRequest validates the
// struct directly, so all of these sections are visible to the filter.
//
// Multi-question requests aren't generated: the filter would build a
// multi-question reply via SetReply, which Pack can't serialize (only the first
// question is written). The response-side ">1 question" check is covered
// separately via faultExtraQuestion.
func genRequestMsg(t *rapid.T) *dns.Msg {
	t.Log("generating request")

	msg := new(dns.Msg)
	msg.ID = uint16(rapid.IntRange(0, 0xffff).Draw(t, "id"))
	msg.Opcode = dns.OpcodeQuery

	switch rapid.IntRange(0, 9).Draw(t, "reqShape") {
	case 0:
		// no questions
	case 1:
		msg.Response = true
		msg.Question = []dns.RR{genQuestion(t)}
	case 2:
		msg.Opcode = genOpcode(t)
		msg.Question = []dns.RR{genQuestion(t)}
	case 3:
		q := genQuestion(t)
		msg.Question = []dns.RR{q}
		msg.Answer = []dns.RR{genAnswerRR(t, q.Header().Name)}
	case 4:
		msg.Question = []dns.RR{genQuestion(t)}
		msg.Ns = genNoiseRRs(t, "reqNs")
	case 5:
		msg.Question = []dns.RR{genQuestion(t)}
		msg.Extra = genNoiseRRs(t, "reqExtra")
	default:
		msg.Question = []dns.RR{genQuestion(t)}
	}

	return msg
}

func genQuestion(t *rapid.T) dns.RR {
	qType := genQType(t)
	q := dns.TypeToRR[qType]()
	qh := q.Header()
	qh.Name = dnsutil.Fqdn(genName(t, genBaseName(t), qType))
	qh.Class = genClass(t)
	return q
}

// --- response generation ---------------------------------------------------

func genResponseMsg(t *rapid.T, req *dns.Msg) *dns.Msg {
	t.Log("generating response")

	resp := &dns.Msg{
		MsgHeader: req.MsgHeader,
	}
	if rapid.IntRange(0, 4).Draw(t, "setResponse") == 0 {
		resp.Response = true
	}
	if rapid.IntRange(0, 4).Draw(t, "randomRcode") == 0 {
		resp.Rcode = genRcode(t)
	}
	if rapid.IntRange(0, 4).Draw(t, "mismatchOpcode") == 0 {
		resp.Opcode = genOpcode(t)
	}

	if rapid.IntRange(0, 6).Draw(t, "noQuestions") != 0 {
		qType := dns.RRToType(req.Question[0])
		if rapid.IntRange(0, 6).Draw(t, "mismatchQType") == 0 {
			qType = genQType(t)
		}

		reqQHdr := req.Question[0].Header()
		q := dns.TypeToRR[qType]()
		qHdr := q.Header()
		qHdr.Name = reqQHdr.Name
		qHdr.Class = reqQHdr.Class

		if rapid.IntRange(0, 4).Draw(t, "mismatchQName") == 0 {
			qHdr.Name = genName(t, genBaseName(t), qType)
		}
		if rapid.IntRange(0, 4).Draw(t, "mismatchClass") == 0 {
			qHdr.Class = genClass(t)
		}
		resp.Question = []dns.RR{q}

		// a second question makes the response violate RFC 9619 and must be
		// rejected, so only ever add one on top of the matching question.
		if rapid.IntRange(0, 4).Draw(t, "extraQuestion") == 0 {
			resp.Question = append(resp.Question, genQuestion(t))
		}
	}

	possibleOwnerNames := []string{
		allowedDomain, allowedTarget, disallowedDomain, chainDomainA,
	}
	if len(req.Question) > 0 {
		possibleOwnerNames = append(possibleOwnerNames, req.Question[0].Header().Name)
	}

	n := rapid.IntRange(0, 3).Draw(t, "nAnswers")
	owner := rapid.SampledFrom(possibleOwnerNames).Draw(t, "firstOwner")
	for range n {
		rr := genAnswerRR(t, genCase(t, owner))
		resp.Answer = append(resp.Answer, rr)
		if target, targetBearing := rrTarget(rr); targetBearing && target != "" && target != "." {
			owner = norm(target)
		}
	}

	if rapid.IntRange(0, 2).Draw(t, "addAuthority") == 0 {
		resp.Ns = genAuthorityRRs(t, req)
	}
	if rapid.IntRange(0, 2).Draw(t, "addAdditional") == 0 {
		resp.Extra = genNoiseRRs(t, "extra")
	}

	return resp
}

// genAuthorityRRs draws records for the Authority (Ns) section: inert noise
// records plus SOA records, the only type stripResponse ever retains. Both are
// always drawn so that a response mixes records that must be dropped with ones
// that may survive.
func genAuthorityRRs(t *rapid.T, req *dns.Msg) []dns.RR {
	rrs := genNoiseRRs(t, "ns")
	for range rapid.IntRange(0, 2).Draw(t, "nSOA") {
		rrs = append(rrs, genSOA(t, req.Question[0].Header().Name))
	}
	return rrs
}

// genSOA draws an SOA record for the Authority section, covering every branch
// of stripResponse's filter: an owner that is the question name itself, an
// ancestor of it, or the root (all retained), and an unrelated owner (dropped).
// The class is drawn so the class-mismatch drop path is exercised too. Every
// field stripResponse is expected to zero out is given a non-zero value.
func genSOA(t *rapid.T, qname string) dns.RR {
	owner := qname
	switch rapid.IntRange(0, 3).Draw(t, "soaOwner") {
	case 0:
		owner = dnsutil.Fqdn(disallowedDomain)
	case 1:
		owner = "."
	case 2:
		if idx, end := dnsutil.Next(qname, 0); !end {
			owner = qname[idx:]
		}
	}

	return &dns.SOA{
		Hdr: dns.Header{
			Name:  owner,
			Class: genClass(t),
			TTL:   uint32(rapid.IntRange(0, 200000).Draw(t, "soaTTL")),
		},
		SOA: rdata.SOA{
			Ns:      dnsutil.Fqdn(disallowedDomain),
			Mbox:    dnsutil.Fqdn(disallowedDomain),
			Serial:  rapid.Uint32Range(1, 1<<20).Draw(t, "soaSerial"),
			Refresh: rapid.Uint32Range(1, 1<<20).Draw(t, "soaRefresh"),
			Retry:   rapid.Uint32Range(1, 1<<20).Draw(t, "soaRetry"),
			Expire:  rapid.Uint32Range(1, 1<<20).Draw(t, "soaExpire"),
			Minttl:  uint32(rapid.IntRange(0, 200000).Draw(t, "soaMinTTL")),
		},
	}
}

// TODO: add TXT records as well
// genNoiseRRs draws records for the Authority (Ns) and Additional (Extra)
// sections. The filter validates and acts on the Answer section only and
// strips Ns/Extra from successful responses, so these must be completely inert.
// They're built "poisoned" — a disallowed owner plus an arbitrary IP or target
// — so a regression that starts validating or acting on them shows up.
func genNoiseRRs(t *rapid.T, label string) []dns.RR {
	n := rapid.IntRange(1, 2).Draw(t, label+"Count")
	rrs := make([]dns.RR, 0, n)
	for range n {
		hdr := dns.Header{Name: dnsutil.Fqdn(disallowedDomain), Class: dns.ClassINET, TTL: 60}
		switch rapid.IntRange(0, 2).Draw(t, label+"Kind") {
		case 0:
			rrs = append(rrs, &dns.A{Hdr: hdr, A: rdata.A{Addr: GenIPv4Addr().Draw(t, label+"A")}})
		case 1:
			rrs = append(rrs, &dns.AAAA{Hdr: hdr, AAAA: rdata.AAAA{Addr: GenIPv6Addr().Draw(t, label+"AAAA")}})
		default:
			rrs = append(rrs, &dns.CNAME{Hdr: hdr, CNAME: rdata.CNAME{Target: dnsutil.Fqdn(disallowedDomain)}})
		}
	}
	return rrs
}

// genAnswerRR builds one answer RR of a randomly chosen type with the given
// owner and a drawn TTL (spanning below minTTL and above maxTTL to exercise
// clamping). The A6/AAAA4 kinds put an address of the wrong family in the RR to
// exercise the family-mismatch reject paths.
func genAnswerRR(t *rapid.T, owner string) dns.RR {
	hdr := dns.Header{
		Name:  dnsutil.Fqdn(owner),
		Class: genClass(t),
		TTL:   uint32(rapid.IntRange(0, 200000).Draw(t, "ttl")),
	}

	switch rapid.SampledFrom([]string{
		"A", "AAAA", "A6", "AAAA4", "CNAME", "SRV", "HTTPS", "SVCB", "MX", "TXT", "UNKNOWN",
	}).Draw(t, "rrkind") {
	case "A":
		return &dns.A{Hdr: hdr, A: rdata.A{Addr: GenIPv4Addr().Draw(t, "a")}}
	case "AAAA":
		return &dns.AAAA{Hdr: hdr, AAAA: rdata.AAAA{Addr: genAAAA(t)}}
	case "A6":
		return &dns.A{Hdr: hdr, A: rdata.A{Addr: GenIPv6Addr().Draw(t, "a6")}}
	case "AAAA4":
		return &dns.AAAA{Hdr: hdr, AAAA: rdata.AAAA{Addr: GenIPv4Addr().Draw(t, "aaaa4")}}
	case "CNAME":
		return &dns.CNAME{Hdr: hdr, CNAME: rdata.CNAME{Target: genTarget(t)}}
	case "SRV":
		return &dns.SRV{Hdr: hdr, SRV: rdata.SRV{Priority: 1, Weight: 1, Port: 443, Target: genTarget(t)}}
	case "HTTPS":
		return &dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr, SVCB: rdata.SVCB{Target: genTarget(t)}}}
	case "SVCB":
		return &dns.SVCB{Hdr: hdr, SVCB: rdata.SVCB{Target: genTarget(t)}}
	case "MX":
		return &dns.MX{Hdr: hdr, MX: rdata.MX{Preference: 10, Mx: genTarget(t)}}
	case "TXT":
		return &dns.TXT{Hdr: hdr, TXT: rdata.TXT{Txt: []string{"v=spf1"}}}
	default: // UNKNOWN — an unsupported numeric type via RFC3597
		return &dns.RFC3597{Hdr: hdr, RFC3597: rdata.RFC3597{RRType: 65280, Data: "00"}}
	}
}

// genAAAA draws an IPv6 address, occasionally an IPv4-mapped one so the
// Is4In6 reject path is exercised.
func genAAAA(t *rapid.T) netip.Addr {
	if rapid.IntRange(0, 3).Draw(t, "mapped") == 0 {
		return netip.AddrFrom16(GenIPv4Addr().Draw(t, "mapped4").As16())
	}
	return GenIPv6Addr().Draw(t, "aaaa")
}

// genTarget draws an RR target: pool names (with casing) and the legal "." case.
func genTarget(t *rapid.T) string {
	if rapid.IntRange(0, 8).Draw(t, "targetShape") == 0 {
		return "." // root domain is allowed
	}
	base := genBaseName(t)
	// set the qtype to 0 to hit the default case were no prefixes
	// are common
	target := genPrefixLabels(t, prefixCountsFor(t, 0)) + base
	return dnsutil.Fqdn(genCase(t, target))
}

// --- name generation -------------------------------------------------------

// genBaseName draws a base domain, mostly well-formed but occasionally a
// (packable) malformed one to exercise the validDomainName reject path.
func genBaseName(t *rapid.T) string {
	if rapid.IntRange(0, 9).Draw(t, "malformedName") == 0 {
		return rapid.SampledFrom(malformedNames).Draw(t, "badName").name
	}
	return rapid.SampledFrom(wellFormedNames).Draw(t, "goodName").name
}

// genName builds a wire name: base domain, optional qtype-appropriate prefix
// labels, and 0x20 casing.
func genName(t *rapid.T, base string, qtype uint16) string {
	return genCase(t, genPrefixLabels(t, prefixCountsFor(t, qtype))+base)
}

// prefixCountsFor biases the number of _prefix labels toward the values that
// make a name valid for the given qtype, while still drawing invalid counts so
// both paths are exercised.
func prefixCountsFor(t *rapid.T, qtype uint16) int {
	var counts []int
	switch qtype {
	case dns.TypeSRV: // valid: exactly 2
		counts = []int{2, 2, 2, 2, 0, 1, 3}
	case dns.TypeHTTPS: // valid: 0 or 2
		counts = []int{0, 0, 2, 2, 1, 3}
	case dns.TypeSVCB: // valid: 1 or 2
		counts = []int{1, 1, 2, 2, 0, 3}
	default: // valid: 0
		counts = []int{0, 0, 0, 0, 1, 2, 3}
	}
	return rapid.SampledFrom(counts).Draw(t, "nPrefixLabels")
}

// genPrefixLabels returns n leading "_label." prefix labels (e.g. "_sip._tcp.").
func genPrefixLabels(t *rapid.T, n int) string {
	var sb strings.Builder
	for range n {
		sb.WriteString(rapid.SampledFrom([]string{"_http", "_https", "_sip", "_tcp", "_udp"}).Draw(t, "prefixLabel"))
		sb.WriteByte('.')
	}
	return sb.String()
}

// genCase applies a 0x20 (case) transformation. DNS is case-insensitive on the
// wire, so every variant must be handled identically.
func genCase(t *rapid.T, s string) string {
	switch rapid.IntRange(0, 2).Draw(t, "case") {
	case 0:
		return strings.ToUpper(s)
	case 1:
		return toggleAlternating(s)
	default:
		return s
	}
}

func toggleAlternating(s string) string {
	b := []byte(s)
	flip := false
	for i, c := range b {
		flip = !flip
		if !flip {
			continue
		}
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = c - 32
		case c >= 'A' && c <= 'Z':
			b[i] = c + 32
		}
	}
	return string(b)
}

func genRcode(t *rapid.T) uint16 {
	return rapid.SampledFrom([]uint16{
		dns.RcodeSuccess, dns.RcodeFormatError, dns.RcodeServerFailure,
		dns.RcodeNameError, dns.RcodeNotImplemented, dns.RcodeRefused,
		dns.RcodeYXDomain, dns.RcodeYXRrset, dns.RcodeNXRrset,
		dns.RcodeNotAuth, dns.RcodeNotZone, dns.RcodeBadSig,
		dns.RcodeBadVers, dns.RcodeBadKey, dns.RcodeBadTime,
		dns.RcodeBadMode, dns.RcodeBadName, dns.RcodeBadAlg,
		dns.RcodeBadTrunc, dns.RcodeBadCookie,
	}).Draw(t, "rcode")
}

func genOpcode(t *rapid.T) uint8 {
	return rapid.SampledFrom([]uint8{
		dns.OpcodeQuery, dns.OpcodeIQuery, dns.OpcodeStatus,
		dns.OpcodeNotify, dns.OpcodeUpdate, dns.OpcodeStateful,
	}).Draw(t, "opcode")
}

// genQType draws a qtype: mostly supported, sometimes TXT (unsupported answer
// type) so the deny-by-default path is exercised on the question side too.
func genQType(t *rapid.T) uint16 {
	return rapid.SampledFrom([]uint16{
		dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeSRV,
		dns.TypeHTTPS, dns.TypeSVCB, dns.TypeMX, dns.TypeTXT,
	}).Draw(t, "qtype")
}

func genClass(t *rapid.T) uint16 {
	if rapid.IntRange(0, 4).Draw(t, "randomQClass") == 0 {
		return rapid.SampledFrom([]uint16{
			dns.ClassCSNET, dns.ClassCHAOS, dns.ClassHESIOD,
			dns.ClassNONE, dns.ClassANY,
		}).Draw(t, "qclass")
	}
	return dns.ClassINET
}
