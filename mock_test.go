package egresseddie

// NOTE: This file is mostly AI generated and was cleaned up and
// reviewed by a human.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"go.uber.org/zap"
)

// mockEnforcer is an enforcer that records the IPs and TTLs it was asked to
// allow instead of writing them to nftables sets. It panics if an IP is added
// with a zero TTL: the real nftables sets are created with `flags timeout`, so
// a zero timeout would mean "never expires", which can never legitimately
// happen because clampTTL floors every TTL at the configured minTTL (>= 1s).
type mockEnforcer struct {
	ipv4 map[netip.Addr]uint32
	ipv6 map[netip.Addr]uint32
}

func newMockEnforcer() *mockEnforcer {
	return &mockEnforcer{
		ipv4: make(map[netip.Addr]uint32),
		ipv6: make(map[netip.Addr]uint32),
	}
}

func (m *mockEnforcer) addIPs(_ *zap.Logger, ipv4ToAllow, ipv6ToAllow map[netip.Addr]uint32) error {
	for ip, ttl := range ipv4ToAllow {
		if ttl == 0 {
			panic(fmt.Sprintf("enforcer: IPv4 address %s added with a zero TTL", ip))
		}
		m.ipv4[ip] = ttl
	}
	for ip, ttl := range ipv6ToAllow {
		if ttl == 0 {
			panic(fmt.Sprintf("enforcer: IPv6 address %s added with a zero TTL", ip))
		}
		m.ipv6[ip] = ttl
	}

	return nil
}

// snapshot returns a copy of every IP added so far, keyed to its TTL. IPv4 and
// IPv6 keys never collide, so they're merged into one map.
func (m *mockEnforcer) snapshot() map[netip.Addr]uint32 {
	out := make(map[netip.Addr]uint32, len(m.ipv4)+len(m.ipv6))
	maps.Copy(out, m.ipv4)
	maps.Copy(out, m.ipv6)
	return out
}

// respFault is a single deliberate flaw injected into an upstream response to
// exercise a response validation branch. At most one is applied per response.
type respFault int

const (
	faultNone respFault = iota
	// faultDropQuestion sends a response with no question (errMalformed).
	faultDropQuestion
	// faultExtraQuestion sends a response with two questions.
	faultExtraQuestion
	// faultID sends a response whose ID doesn't match the request.
	faultID
	// faultNameDifferent replaces the question name with a different domain.
	faultNameDifferent
	// faultNameCase re-cases the question name; a mismatch only under the
	// exact comparison used for UDP upstreams.
	faultNameCase
	// faultClass sends a response whose question class doesn't match.
	faultClass
	// faultType sends a response whose question type doesn't match.
	faultType
	// faultOpcode sends a response whose opcode doesn't match.
	faultOpcode
)

// respRecipe describes the upstream reply the mockSender returns for the next
// forwarded request. The answer/authority/additional records are built in the
// test goroutine; the question is correlated to the actually-forwarded request
// at send time (so it matches even after the filter randomizes the ID and 0x20
// case of a UDP upstream request), then a single optional fault is applied.
type respRecipe struct {
	answer []dns.RR
	ns     []dns.RR
	extra  []dns.RR

	fault       respFault
	wrongDomain string // used by faultNameDifferent
}

// mockSender is an in-process resolve.DNSSender. It returns a response built
// from a recipe and reports a configurable transport type so the UDP upstream
// anti-spoofing path can be exercised.
type mockSender struct {
	transport string
	called    bool
	recipe    *respRecipe
}

// prepare configures the sender for the next exchange and resets called.
func (m *mockSender) prepare(transport string, r *respRecipe) {
	m.transport = transport
	m.recipe = r
	m.called = false
}

func (m *mockSender) SendRequest(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
	m.called = true

	r := m.recipe
	if r == nil {
		r = &respRecipe{}
	}
	if len(req.Question) == 0 {
		return nil, errors.New("mockSender: forwarded request has no question")
	}

	q := req.Question[0]
	reqType := dns.RRToType(q)
	reqName := q.Header().Name
	reqClass := q.Header().Class

	resp := new(dns.Msg)
	resp.Response = true
	resp.ID = req.ID
	resp.Opcode = req.Opcode

	qType := reqType
	qName := reqName
	qClass := reqClass

	switch r.fault {
	case faultID:
		resp.ID = req.ID + 1
	case faultNameDifferent:
		qName = dnsutil.Fqdn(r.wrongDomain)
	case faultNameCase:
		qName = toggleAlternating(reqName)
	case faultClass:
		qClass = dns.ClassCHAOS
	case faultType:
		qType = otherQType(reqType)
	case faultOpcode:
		resp.Opcode = dns.OpcodeStatus
	default:
		// faultNone / faultDropQuestion / faultExtraQuestion don't touch the
		// question fields; they're handled by the question section switch below.
	}

	qRR := dns.TypeToRR[qType]()
	qh := qRR.Header()
	qh.Name = qName
	qh.Class = qClass

	switch r.fault {
	case faultDropQuestion:
		resp.Question = nil
	case faultExtraQuestion:
		resp.Question = []dns.RR{qRR, extraQuestionRR()}
	default:
		resp.Question = []dns.RR{qRR}
	}

	resp.Answer = r.answer
	resp.Ns = r.ns
	resp.Extra = r.extra

	return resp, nil
}

func (m *mockSender) TransportType() string {
	return m.transport
}

// otherQType returns an allowed question type different from t so the response
// question type mismatch branch is exercised.
func otherQType(t uint16) uint16 {
	if t == dns.TypeA {
		return dns.TypeAAAA
	}
	return dns.TypeA
}

func extraQuestionRR() dns.RR {
	rr := dns.TypeToRR[dns.TypeA]()
	h := rr.Header()
	h.Name = dnsutil.Fqdn(allowedDomain)
	h.Class = dns.ClassINET
	return rr
}

// mockResponseWriter is a dns.ResponseWriter that captures the response the
// filter writes instead of sending it over a socket. network selects whether
// the filter treats the request as arriving over UDP or TCP (via
// dnsutil.Network, which keys off RemoteAddr's type).
type mockResponseWriter struct {
	network string
	written []byte
}

func (w *mockResponseWriter) Write(p []byte) (int, error) {
	w.written = append(w.written, p...)
	return len(p), nil
}

func (w *mockResponseWriter) RemoteAddr() net.Addr {
	if w.network == "tcp" {
		return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	}
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
}

func (w *mockResponseWriter) LocalAddr() net.Addr {
	if w.network == "tcp" {
		return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
	}
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
}

func (w *mockResponseWriter) Conn() net.Conn        { return nil }
func (w *mockResponseWriter) Close() error          { return nil }
func (w *mockResponseWriter) Session() *dns.Session { return nil }
func (w *mockResponseWriter) Hijack()               {}

// response unpacks the captured reply. Msg.WriteTo (used via io.Copy against a
// non-*net.UDPConn writer) length-prefixes the packed message with a uint16, so
// strip those two bytes before unpacking.
func (w *mockResponseWriter) response() *dns.Msg {
	if len(w.written) < 2 {
		panic("mockResponseWriter: no response written")
	}
	msg := &dns.Msg{Data: w.written[2:]}
	if err := msg.Unpack(); err != nil {
		panic(fmt.Sprintf("mockResponseWriter: unpacking response: %v", err))
	}
	return msg
}
