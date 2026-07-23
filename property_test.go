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

	me := newMockEnforcer()
	sender := &mockSender{}

	maxPossibleTTL := (24 * time.Hour) / time.Second
	minTTL := rapid.UintRange(1, uint(maxPossibleTTL)).Draw(t, "minTTL")
	maxTTL := rapid.UintRange(minTTL, uint(maxPossibleTTL)).Draw(t, "maxTTL")

	config := &Config{
		TableName: "egress-eddie",
		Filters: []FilterOptions{{
			Name: "prop",
			// listenPort must be non-zero to pass checkConfig; the servers are
			// never started so nothing is bound.
			ListenPort:            53,
			MinTTL:                new(time.Duration(minTTL) * time.Second),
			MaxTTL:                new(time.Duration(maxTTL) * time.Second),
			DisallowedAction:      actionString(action),
			AllowedDomains:        []string{allowedDomain},
			AllowedTargets:        []string{allowedTarget},
			AllowedAnswerCIDRs:    allowedCIDRs,
			DisallowedAnswerCIDRs: disallowedCIDRs,
		}},
		sender:          sender,
		enforcerCreator: func(*FilterOptions) (enforcer, error) { return me, nil },
	}
	if err := checkConfig(config); err != nil {
		t.Fatalf("checking config: %v", err)
	}

	// Build the filter but never start the DNS servers; requests are handed
	// straight to handleRequest with a mock ResponseWriter.
	servers, err := createServers(logger, config, false, *debugLogging)
	if err != nil {
		t.Fatalf("creating servers: %v", err)
	}
	t.Cleanup(func() { closeServers(servers) })

	f := &servers[0].filter
	m := newModel(f.addrChecker, f.opts.minTTLSecs, f.opts.maxTTLSecs)
	w := new(mockResponseWriter)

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
func exchange(t *rapid.T, logger *zap.Logger, m *model, me *mockEnforcer, sender *mockSender, w *mockResponseWriter, f *filter, action disallowedAction) {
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

		// Compute and apply the model against the answer records before the
		// filter mutates their TTLs in place.
		respOc := m.responseOutcome(t, reqMsg, respMsg, mismatchID, mismatchQName, udpUpstream)
		if respOc == outAccept && respMsg.Rcode == dns.RcodeSuccess {
			m.applyAnswers(respMsg.Answer)
		}
		expected = respOc

		sender.prepare(upstream, !mismatchID, !mismatchQName, respMsg)
	} else {
		// the resolver shouldn't be hit; give it a benign recipe just in case.
		sender.prepare(upstream, true, true, bogusResp)
		expected = reqOc
	}

	w.reset(upstream)
	f.handleRequest(t.Context(), logger, w, reqMsg)
	resp, err := w.response()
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
	// an accepted response must have its authority and additional sections
	// stripped before being returned to the client.
	if expected == outAccept && (len(resp.Ns) != 0 || len(resp.Extra) != 0) {
		t.Fatalf("accepted response not stripped: ns=%d extra=%d", len(resp.Ns), len(resp.Extra))
	}

	assertEnforcer(t, m, me)
	assertTargets(t, m, f)
}

func assertEnforcer(t *rapid.T, m *model, me *mockEnforcer) {
	got := me.snapshot()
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

func assertTargets(t *rapid.T, m *model, f *filter) {
	if got := f.allowedTargets.Len(); got != len(m.allowedTargets) {
		t.Fatalf("allowedTargets count: want %d got %d", len(m.allowedTargets), got)
	}
	for target := range m.allowedTargets {
		if !f.allowedTargets.Exists(target) {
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

		if rapid.IntRange(0, 4).Draw(t, "extraQuestion") == 0 {
			resp.Question = append(resp.Question, genQuestion(t))
		}
	}

	n := rapid.IntRange(0, 3).Draw(t, "nAnswers")
	owner := rapid.SampledFrom([]string{
		allowedDomain, allowedTarget, disallowedDomain, chainDomainA,
	}).Draw(t, "firstOwner")
	for range n {
		rr := genAnswerRR(t, genCase(t, owner))
		resp.Answer = append(resp.Answer, rr)
		if target, targetBearing := rrTarget(rr); targetBearing && target != "" && target != "." {
			owner = norm(target)
		}
	}

	if rapid.IntRange(0, 2).Draw(t, "addAuthority") == 0 {
		resp.Ns = genNoiseRRs(t, "ns")
	}
	if rapid.IntRange(0, 2).Draw(t, "addAdditional") == 0 {
		resp.Extra = genNoiseRRs(t, "extra")
	}

	return resp
}

// TODO: add SOA and TXT records as well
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
	return dnsutil.Fqdn(genCase(t, genBaseName(t)))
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
