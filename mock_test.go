package egresseddie

// NOTE: This file is mostly AI generated and was cleaned up and
// reviewed by a human.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"codeberg.org/miekg/dns"
	"go.uber.org/zap"
)

// enable to expand the fuzzing seed corpus
const shouldWriteDNSPackets = false

var (
	// errUpstream is returned by mockSender when a send failure is injected,
	// exercising the SERVFAIL path for a request that never gets a response.
	errUpstream = errors.New("mock upstream failure")
	// errEnforcer is returned by mockEnforcer when an allow failure is
	// injected, exercising the SERVFAIL path for an otherwise valid response
	// whose IPs can't be programmed.
	errEnforcer = errors.New("mock enforcer failure")
)

// mockEnforcer is an enforcer that records the IPs and TTLs it was asked to
// allow instead of writing them to nftables sets. It panics if an IP is added
// with a zero TTL: the real nftables sets are created with `flags timeout`, so
// a zero timeout would mean "never expires", which can never legitimately
// happen because clampTTL floors every TTL at the configured minTTL (>= 1s).
type mockEnforcer struct {
	ipv4 map[netip.Addr]uint32
	ipv6 map[netip.Addr]uint32

	err error
}

func newMockEnforcer() *mockEnforcer {
	return &mockEnforcer{
		ipv4: make(map[netip.Addr]uint32),
		ipv6: make(map[netip.Addr]uint32),
	}
}

// setErr injects an error to be returned by subsequent addIPs calls, or
// clears a previously injected one when err is nil. A failing enforcer must
// record nothing, so the injected error is returned before any IP is added.
func (m *mockEnforcer) setErr(err error) {
	m.err = err
}

func (m *mockEnforcer) addIPs(_ *zap.Logger, ipv4ToAllow, ipv6ToAllow map[netip.Addr]uint32) error {
	if m.err != nil {
		return m.err
	}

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

func (m *mockEnforcer) len() int {
	return len(m.ipv4) + len(m.ipv6)
}

func (m *mockEnforcer) clear() {
	clear(m.ipv4)
	clear(m.ipv6)
	m.err = nil
}

// mockSender is an in-process resolve.DNSSender. It returns a response built
// from a recipe and reports a configurable transport type so the UDP upstream
// anti-spoofing path can be exercised.
type mockSender struct {
	transport string
	called    bool

	matchID    bool
	matchQName bool
	resp       *dns.Msg
	err        error
}

// prepare configures the sender for the next exchange and resets called. A
// non-nil err makes the send fail instead of returning resp, so the caller
// sees the same shape of failure as an unreachable upstream resolver.
func (m *mockSender) prepare(transport string, matchID, matchQName bool, resp *dns.Msg, err error) {
	m.transport = transport
	m.matchID = matchID
	m.matchQName = matchQName
	m.resp = resp
	m.err = err
	m.called = false
}

func (m *mockSender) SendRequest(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
	m.called = true

	if len(req.Question) == 0 {
		return nil, errors.New("mockSender: forwarded request has no question")
	}
	if m.err != nil {
		return nil, m.err
	}
	resp := m.resp

	resp.ID = req.ID + 1
	if m.matchID {
		resp.ID = req.ID
	}

	// handle question name case randomization when the upstream
	// transport is over UDP
	if len(resp.Question) > 0 {
		reqQName := req.Question[0].Header().Name
		respQName := resp.Question[0].Header().Name
		if m.transport == "udp" && strings.EqualFold(reqQName, respQName) {
			if m.matchQName {
				resp.Question[0].Header().Name = reqQName
			} else {
				// stand in for a resolver that doesn't echo the 0x20
				// randomized name; inverting the case guarantees a mismatch
				// even when the randomization happened to be a no-op
				resp.Question[0].Header().Name = invertCase(reqQName)
			}
		}
	}

	if shouldWriteDNSPackets {
		writeDNSPackets(req, resp)
	}

	return resp, nil
}

func (m *mockSender) TransportType() string {
	return m.transport
}

// invertCase flips the case of every letter in s, so the result always
// differs from s as long as s contains at least one letter.
func invertCase(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = c - 32
		case c >= 'A' && c <= 'Z':
			b[i] = c + 32
		}
	}
	return string(b)
}

// writeDNSPackets writes the packed request and response bytes to disk
// for use in building a seed corpus for fuzzing.
func writeDNSPackets(req, resp *dns.Msg) {
	p := filepath.Join("testdata", "dns_packets")

	if err := req.Pack(); err != nil {
		return
	}
	if err := resp.Pack(); err != nil {
		return
	}
	// build the filename from a hash of both so that the seed corpus
	// can be built with the original request and response pairs
	sum := sha256.Sum256(slices.Concat(req.Data, resp.Data))
	hexHash := hex.EncodeToString(sum[:])

	reqPath := filepath.Join(p, "requests", hexHash)
	if err := os.WriteFile(reqPath, req.Data, 0o644); err != nil {
		panic(err)
	}

	respPath := filepath.Join(p, "responses", hexHash)
	if err := os.WriteFile(respPath, resp.Data, 0o644); err != nil {
		panic(err)
	}
}

// mockResponseWriter is a dns.ResponseWriter that captures the response the
// filter writes instead of sending it over a socket. network selects whether
// the filter treats the request as arriving over UDP or TCP (via
// dnsutil.Network, which keys off RemoteAddr's type).
type mockResponseWriter struct {
	network string
	written []byte
}

func (w *mockResponseWriter) reset(network string) {
	w.network = network
	w.written = w.written[:0]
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
func (w *mockResponseWriter) response() (*dns.Msg, error) {
	if len(w.written) < 2 {
		return nil, errors.New("mockResponseWriter: no response written")
	}
	msg := &dns.Msg{Data: w.written[2:]}
	if err := msg.Unpack(); err != nil {
		return nil, fmt.Errorf("mockResponseWriter: unpacking response: %w", err)
	}
	return msg, nil
}
