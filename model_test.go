package egresseddie

// NOTE: This file is mostly AI generated and was cleaned up and
// reviewed by a human.

import (
	"net/netip"
	"slices"
	"strings"

	"code.dny.dev/ssrf"
	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"pgregory.net/rapid"
)

// outcome is the observable result of a single request/response exchange, as
// predicted by the model. It maps to the rcode the client should receive.
type outcome int

const (
	// outAccept: the response is allowed; the client gets a success rcode.
	outAccept outcome = iota
	// outFormErr: the request or response was malformed (errMalformed); with
	// any non-drop disallowed action the client gets a FORMERR rcode.
	outFormErr
	// outActionRcode: the request or response was disallowed; the client gets
	// the rcode dictated by the filter's disallowed action.
	outActionRcode
	// outServeFail: the filter itself failed to handle the exchange — the
	// upstream send errored, or the enforcer refused to allow the answer's
	// IPs — so the client gets a SERVFAIL rcode.
	outServeFail
)

// expectedRcode maps an outcome to the rcode the client should receive given
// the filter's disallowed action. The property test never uses the drop
// action, so a rejected exchange always yields a concrete rcode.
func expectedRcode(oc outcome, action disallowedAction) uint16 {
	switch oc {
	case outAccept:
		return dns.RcodeSuccess
	case outFormErr:
		return dns.RcodeFormatError
	case outServeFail:
		return dns.RcodeServerFailure
	default:
		switch action {
		case refuseRcode:
			return dns.RcodeRefused
		case nxdomainRcode:
			return dns.RcodeNameError
		default:
			return dns.RcodeSuccess
		}
	}
}

// model is an independent oracle that mirrors the filter's validation and the
// side effects of accepted responses (IPs added to the enforcer, targets added
// to the allowedTargets cache). It never calls the code under test, so a bug in
// the filter can't be mirrored into the oracle.
type model struct {
	addrChecker *ssrf.Guardian
	// allowedIPs maps every IP an accepted answer added to its clamped TTL in
	// seconds, mirroring what the enforcer received.
	allowedIPs map[netip.Addr]uint32
	// allowedTargets maps every normalized target an accepted answer added to
	// its clamped TTL, mirroring the filter's allowedTargets cache.
	allowedTargets map[string]uint32

	minTTL uint32
	maxTTL uint32
}

func newModel(ac *ssrf.Guardian, minTTL, maxTTL uint32) *model {
	return &model{
		addrChecker:    ac,
		allowedIPs:     make(map[netip.Addr]uint32),
		allowedTargets: make(map[string]uint32),
		minTTL:         minTTL,
		maxTTL:         maxTTL,
	}
}

func (m *model) clamp(ttl uint32) uint32 {
	return min(max(ttl, m.minTTL), m.maxTTL)
}

// norm lowercases a name and trims a single trailing dot so names can be
// compared case-insensitively, independent of the filter's PrepareDomainName.
func norm(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func inAllowedDomains(name string) bool {
	return norm(name) == allowedDomain
}

func inAllowedTargets(name string) bool {
	return norm(name) == allowedTarget
}

// wellFormedName reports whether validDomainName accepts the (normalized) name,
// by consulting the validity tags recorded when the name pools were built — it
// never re-derives validDomainName's logic. Every base name the generators
// produce is registered in nameValidity; an unregistered name (e.g. one that
// still carries a "_" prefix label) is treated as malformed, matching the
// filter's rejection of it.
func wellFormedName(n string) bool {
	return nameValidity[n]
}

// requestOutcome mirrors (*filter).validateRequest in non-permissive mode: it
// returns whether the request reaches the upstream resolver and, if not, the
// outcome the client should observe.
func (m *model) requestOutcome(t *rapid.T, req *dns.Msg) (reaches bool, oc outcome) {
	if len(req.Question) == 0 {
		t.Log("request has no questions")
		return false, outFormErr
	}
	if len(req.Question) > 1 {
		t.Log("request has more than one question")
		return false, outActionRcode
	}
	if req.Response || len(req.Answer) > 0 || len(req.Ns) > 0 {
		t.Log("request is not a request")
		return false, outFormErr
	}
	if len(req.Extra) > 0 {
		t.Log("request has extra records")
		return false, outActionRcode
	}

	q := req.Question[0]
	h := q.Header()
	if req.Opcode != dns.OpcodeQuery {
		t.Log("request opcode is not QUERY")
		return false, outActionRcode
	}
	if h.Class != dns.ClassINET {
		t.Log("request question class is not INET")
		return false, outActionRcode
	}
	qtype := dns.RRToType(q)
	if !slices.Contains(allowedRRTypes, qtype) {
		t.Logf("request question type %s is not allowed", rrTypeToString(qtype))
		return false, outActionRcode
	}
	if !m.validateName(qtype, h.Name) {
		t.Log("request question name is not allowed")
		return false, outActionRcode
	}

	return true, outAccept
}

// responseOutcome mirrors (*filter).validateResponse for a response built from
// the given recipe. udpUpstream selects the exact vs case-insensitive question
// name comparison. It assumes the request already reached the resolver.
func (m *model) responseOutcome(t *rapid.T, req, resp *dns.Msg, mismatchID, mismatchQName, udpUpstream bool) outcome {
	if mismatchID {
		t.Log("response ID does not match request ID")
		return outActionRcode
	}
	if len(resp.Question) == 0 {
		t.Log("response has no questions")
		return outActionRcode
	}
	if len(resp.Question) > 1 {
		t.Log("response has more than one question")
		return outActionRcode
	}
	if !resp.Response {
		t.Log("response is not a response")
		return outActionRcode
	}
	if req.Opcode != resp.Opcode {
		t.Logf("request and response opcodes do not match: %s != %s", opcodeToString(req.Opcode), opcodeToString(resp.Opcode))
		return outActionRcode
	}

	reqQType := dns.RRToType(req.Question[0])
	respQType := dns.RRToType(resp.Question[0])
	if reqQType != respQType {
		t.Logf("request and response question types do not match: %s != %s", rrTypeToString(reqQType), rrTypeToString(respQType))
		return outActionRcode
	}

	reqQHdr := req.Question[0].Header()
	respQHdr := resp.Question[0].Header()

	// On a UDP upstream the filter randomizes the question name's case and
	// requires the resolver to echo it back byte for byte. The randomization
	// happens inside the filter, after this oracle runs, so the generated
	// names can't be compared directly: a resolver that doesn't echo is
	// always rejected, whatever name was generated.
	if udpUpstream && mismatchQName {
		t.Log("response question name does not echo the randomized request name")
		return outActionRcode
	}
	if !strings.EqualFold(reqQHdr.Name, respQHdr.Name) {
		t.Logf("request and response question names do not match: %s != %s", reqQHdr.Name, respQHdr.Name)
		return outActionRcode
	}
	if reqQHdr.Class != respQHdr.Class {
		t.Logf("request and response question classes do not match: %s != %s", classToString(reqQHdr.Class), classToString(respQHdr.Class))
		return outActionRcode
	}

	if resp.Rcode != dns.RcodeSuccess {
		return outAccept
	}

	if m.answersValid(t, req, resp.Answer) {
		return outAccept
	}
	return outActionRcode
}

// validateName mirrors (*filter).validateName: it applies the qtype-driven
// _prefix-label rules using the production StripPrefixLabels (format logic,
// safe to share), then the membership check.
func (m *model) validateName(qtype uint16, name string) bool {
	var stripped string
	switch qtype {
	case dns.TypeSRV:
		s, n := StripPrefixLabels(name)
		if n != 2 {
			return false
		}
		stripped = s
	case dns.TypeHTTPS:
		s, n := StripPrefixLabels(name)
		if n != 0 && n != 2 {
			return false
		}
		stripped = s
	case dns.TypeSVCB:
		s, n := StripPrefixLabels(name)
		if n == 0 || n > 2 {
			return false
		}
		stripped = s
	default:
		stripped = name
	}

	return m.domainAllowed(stripped)
}

// domainAllowed mirrors (*filter).domainNameAllowed with isTarget=false: a valid
// name is allowed if it's an allowed domain or has been accumulated as an
// allowed target by a previously accepted answer.
func (m *model) domainAllowed(name string) bool {
	n := norm(name)
	if !wellFormedName(n) {
		return false
	}
	if inAllowedDomains(n) {
		return true
	}
	_, ok := m.allowedTargets[n]
	return ok
}

// targetAllowed mirrors (*filter).targetAllowed / domainNameAllowed with
// isTarget=true.
func (m *model) targetAllowed(target string) bool {
	if target == "." {
		return true
	}
	n := norm(target)
	if !wellFormedName(n) {
		return false
	}
	if inAllowedDomains(n) || inAllowedTargets(n) {
		return true
	}
	_, ok := m.allowedTargets[n]
	return ok
}

// answersValid mirrors (*filter).validateAnswers, including the in-order
// allowedTargets accumulation that lets an earlier RR's target authorize a
// later RR's owner. It never mutates the model.
func (m *model) answersValid(t *rapid.T, req *dns.Msg, answers []dns.RR) bool {
	accumulated := make(map[string]bool)
	reqQHdr := req.Question[0].Header()
	reqClass := reqQHdr.Class
	reqQName := reqQHdr.Name
	reqQType := dns.RRToType(req.Question[0])

	for _, a := range answers {
		h := a.Header()
		if h.Class != reqClass {
			t.Logf("answer RR class does not match request class: %s != %s", classToString(h.Class), classToString(reqClass))
			return false
		}
		ansRRType := dns.RRToType(a)
		if !slices.Contains(allowedRRTypes, ansRRType) {
			t.Logf("disallowed RR type %s for answer", rrTypeToString(ansRRType))
			return false
		}

		rrType := ansRRType
		if strings.EqualFold(reqQName, h.Name) {
			rrType = reqQType
		}
		if !accumulated[norm(h.Name)] {
			if !m.validateName(rrType, h.Name) {
				t.Logf("owner domain name %q in answer of RR type %s is not allowed", h.Name, rrTypeToString(ansRRType))
				return false
			}
		}

		target, targetBearing := rrTarget(a)
		if !targetBearing {
			switch ans := a.(type) {
			case *dns.A:
				if !ans.Addr.Is4() {
					t.Logf("IP address %s in A answer is not an IPv4 address", ans.Addr)
					return false
				}
				if m.addrChecker.SafeAddr(ans.Addr) != nil {
					t.Logf("disallowed IPv4 address %s in A answer", ans.Addr)
					return false
				}
			case *dns.AAAA:
				if !ans.Addr.Is6() || ans.Addr.Is4In6() {
					t.Logf("IP address %s in AAAA answer is not an IPv6 address", ans.Addr)
					return false
				}
				if m.addrChecker.SafeAddr(ans.Addr) != nil {
					t.Logf("disallowed IPv6 address %s in AAAA answer", ans.Addr)
					return false
				}
			}
			continue
		}
		if target == "." {
			continue
		}
		if !m.targetAllowed(target) {
			t.Logf("target domain name %q in answer is not allowed", target)
			return false
		}
		accumulated[norm(target)] = true
	}

	return true
}

// applyAnswers mirrors the side effects of an accepted response: A/AAAA IPs go
// to allowedIPs (the enforcer), target-bearing RRs' targets go to
// allowedTargets, all with the answer's clamped TTL. Only valid to call on an
// accepted response, and only before the response is sent so it does not race
// the filter mutating the shared answer records.
func (m *model) applyAnswers(answers []dns.RR) {
	for _, a := range answers {
		ttl := m.clamp(a.Header().TTL)
		switch ans := a.(type) {
		case *dns.A:
			m.allowedIPs[ans.Addr] = ttl
		case *dns.AAAA:
			m.allowedIPs[ans.Addr] = ttl
		default:
			target, targetBearing := rrTarget(a)
			if targetBearing && target != "" && target != "." {
				m.allowedTargets[norm(target)] = ttl
			}
		}
	}
}

// soaWant is the expected shape of an SOA record that survives stripResponse:
// its owner and clamped TTLs, with every other field zeroed out.
type soaWant struct {
	name   string
	ttl    uint32
	minTTL uint32
}

// expectedAuthority mirrors (*filter).stripResponse's handling of the authority
// section: a success response has it emptied entirely, otherwise only SOA
// records whose class matches the request and whose owner is an ancestor of the
// question name survive, with their TTLs clamped. It must be called before the
// filter runs, as stripResponse zeroes the SOA fields in place. dnsutil.IsBelow
// is the DNS library's ancestor check rather than code under test, so it's safe
// to share here, like StripPrefixLabels above.
func (m *model) expectedAuthority(req, resp *dns.Msg) []soaWant {
	if resp.Rcode == dns.RcodeSuccess {
		return nil
	}

	reqQHdr := req.Question[0].Header()

	var want []soaWant
	for _, rr := range resp.Ns {
		soa, ok := rr.(*dns.SOA)
		if !ok || soa.Hdr.Class != reqQHdr.Class || !dnsutil.IsBelow(soa.Hdr.Name, reqQHdr.Name) {
			continue
		}

		want = append(want, soaWant{
			name:   soa.Hdr.Name,
			ttl:    m.clamp(soa.Hdr.TTL),
			minTTL: m.clamp(soa.Minttl),
		})
	}

	return want
}

// answersHaveIPs reports whether an accepted response would make the filter
// call the enforcer, which only happens when there are A or AAAA answers to
// allow. An enforcer failure is only observable when it is actually called.
func answersHaveIPs(answers []dns.RR) bool {
	for _, a := range answers {
		switch a.(type) {
		case *dns.A, *dns.AAAA:
			return true
		}
	}

	return false
}

// rrTarget mirrors the type switch in validateAnswers. targetBearing
// distinguishes A/AAAA (no target) from CNAME/SRV/... (target). Only RR types
// in allowedRRTypes are considered; other types are rejected by answersValid
// before this is consulted for side effects.
func rrTarget(a dns.RR) (target string, targetBearing bool) {
	switch ans := a.(type) {
	case *dns.A, *dns.AAAA:
		return "", false
	case *dns.CNAME:
		return ans.Target, true
	case *dns.SRV:
		return ans.Target, true
	case *dns.HTTPS:
		return ans.Target, true
	case *dns.SVCB:
		return ans.Target, true
	case *dns.MX:
		return ans.Mx, true
	default:
		return "", false
	}
}
