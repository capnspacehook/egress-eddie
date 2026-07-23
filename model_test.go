package egresseddie

// NOTE: This file is mostly AI generated and was cleaned up and
// reviewed by a human.

import (
	"net/netip"
	"slices"
	"strings"

	"code.dny.dev/ssrf"
	"codeberg.org/miekg/dns"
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
func (m *model) requestOutcome(msg *dns.Msg) (reaches bool, oc outcome) {
	if len(msg.Question) == 0 {
		return false, outFormErr
	}
	if msg.Response || len(msg.Answer) > 0 || len(msg.Ns) > 0 {
		return false, outFormErr
	}
	if len(msg.Question) > 1 {
		return false, outActionRcode
	}
	if len(msg.Extra) > 0 {
		return false, outActionRcode
	}

	q := msg.Question[0]
	h := q.Header()
	if msg.Opcode != dns.OpcodeQuery {
		return false, outActionRcode
	}
	if h.Class != dns.ClassINET {
		return false, outActionRcode
	}
	qtype := dns.RRToType(q)
	if !slices.Contains(allowedRRTypes, qtype) {
		return false, outActionRcode
	}
	if !m.validateName(qtype, h.Name) {
		return false, outActionRcode
	}

	return true, outAccept
}

// responseOutcome mirrors (*filter).validateResponse for a response built from
// the given recipe. udpUpstream selects the exact vs case-insensitive question
// name comparison. It assumes the request already reached the resolver.
func (m *model) responseOutcome(req, resp *dns.Msg) outcome {
	if len(resp.Question) == 0 {
		return outFormErr
	}
	if len(resp.Question) > 1 {
		return outActionRcode
	}
	if !resp.Response {
		return outActionRcode
	}
	if req.Opcode != resp.Opcode {
		return outActionRcode
	}

	reqQType := dns.RRToType(req.Question[0])
	respQType := dns.RRToType(resp.Question[0])
	if reqQType != respQType {
		return outActionRcode
	}

	reqClass := req.Question[0].Header().Class
	respClass := resp.Question[0].Header().Class
	if reqClass != respClass {
		return outActionRcode
	}

	if m.answersValid(resp.Answer, reqClass) {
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
func (m *model) answersValid(answers []dns.RR, reqClass uint16) bool {
	accumulated := make(map[string]bool)

	for _, a := range answers {
		h := a.Header()
		if h.Class != reqClass {
			return false
		}
		rrType := dns.RRToType(a)
		if !slices.Contains(allowedRRTypes, rrType) {
			return false
		}

		owner := norm(h.Name)
		if !accumulated[owner] {
			if !m.validateName(rrType, h.Name) {
				return false
			}
		}

		target, targetBearing := rrTarget(a)
		if !targetBearing {
			switch ans := a.(type) {
			case *dns.A:
				if !ans.Addr.Is4() {
					return false
				}
				if m.addrChecker.SafeAddr(ans.Addr) != nil {
					return false
				}
			case *dns.AAAA:
				if !ans.Addr.Is6() || ans.Addr.Is4In6() {
					return false
				}
				if m.addrChecker.SafeAddr(ans.Addr) != nil {
					return false
				}
			}
			continue
		}
		if target == "." {
			continue
		}
		if !m.targetAllowed(target) {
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
