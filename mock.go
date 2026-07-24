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
	// ErrUpstream is returned by mockSender when a send failure is injected,
	// exercising the SERVFAIL path for a request that never gets a response.
	ErrUpstream = errors.New("mock upstream failure")
	// ErrEnforcer is returned by mockEnforcer when an allow failure is
	// injected, exercising the SERVFAIL path for an otherwise valid response
	// whose IPs can't be programmed.
	ErrEnforcer = errors.New("mock enforcer failure")

	defaultAddr = netip.MustParseAddr("127.0.0.1")
)

// MockEnforcer is an enforcer that records the IPs and TTLs it was asked to
// allow instead of writing them to nftables sets. It panics if an IP is added
// with a zero TTL: the real nftables sets are created with `flags timeout`, so
// a zero timeout would mean "never expires", which can never legitimately
// happen because clampTTL floors every TTL at the configured minTTL (>= 1s).
type MockEnforcer struct {
	ipv4 map[netip.Addr]uint32
	ipv6 map[netip.Addr]uint32

	err error
}

func NewMockEnforcer() *MockEnforcer {
	return &MockEnforcer{
		ipv4: make(map[netip.Addr]uint32),
		ipv6: make(map[netip.Addr]uint32),
	}
}

// SetErr injects an error to be returned by subsequent addIPs calls, or
// clears a previously injected one when err is nil. A failing enforcer must
// record nothing, so the injected error is returned before any IP is added.
func (m *MockEnforcer) SetErr(err error) {
	m.err = err
}

func (m *MockEnforcer) AddIPs(_ *zap.Logger, ipv4ToAllow, ipv6ToAllow map[netip.Addr]uint32) error {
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

// Snapshot returns a copy of every IP added so far, keyed to its TTL. IPv4 and
// IPv6 keys never collide, so they're merged into one map.
func (m *MockEnforcer) Snapshot() map[netip.Addr]uint32 {
	out := make(map[netip.Addr]uint32, len(m.ipv4)+len(m.ipv6))
	maps.Copy(out, m.ipv4)
	maps.Copy(out, m.ipv6)
	return out
}

func (m *MockEnforcer) Len() int {
	return len(m.ipv4) + len(m.ipv6)
}

func (m *MockEnforcer) Clear() {
	clear(m.ipv4)
	clear(m.ipv6)
	m.err = nil
}

// MockSender is an in-process resolve.DNSSender. It returns a response built
// from a recipe and reports a configurable transport type so the UDP upstream
// anti-spoofing path can be exercised.
type MockSender struct {
	transport string
	called    bool

	matchID    bool
	matchQName bool
	resp       *dns.Msg
	err        error
}

// Prepare configures the sender for the next exchange and resets called. A
// non-nil err makes the send fail instead of returning resp, so the caller
// sees the same shape of failure as an unreachable upstream resolver.
func (m *MockSender) Prepare(transport string, matchID, matchQName bool, resp *dns.Msg, err error) {
	m.transport = transport
	m.matchID = matchID
	m.matchQName = matchQName
	m.resp = resp
	m.err = err
	m.called = false
}

func (m *MockSender) SendRequest(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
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

func (m *MockSender) TransportType() string {
	return m.transport
}

func (m *MockSender) Called() bool {
	return m.called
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

// MockResponseWriter is a dns.ResponseWriter that captures the response the
// filter writes instead of sending it over a socket. network selects whether
// the filter treats the request as arriving over UDP or TCP (via
// dnsutil.Network, which keys off RemoteAddr's type).
type MockResponseWriter struct {
	srcAddr netip.Addr
	dstAddr netip.Addr
	network string
	written []byte
}

func NewMockResponseWriter(network string) *MockResponseWriter {
	return &MockResponseWriter{
		srcAddr: defaultAddr,
		dstAddr: defaultAddr,
		network: network,
	}
}

func (m *MockResponseWriter) SetAddrs(srcAddr, dstAddr netip.Addr) {
	m.srcAddr = srcAddr
	m.dstAddr = dstAddr
}

// Reset clears the captured response and sets the network type.
func (m *MockResponseWriter) Reset(network string) {
	m.network = network
	m.written = m.written[:0]
}

func (m *MockResponseWriter) Write(p []byte) (int, error) {
	m.written = append(m.written, p...)
	return len(p), nil
}

func (m *MockResponseWriter) RemoteAddr() net.Addr {
	if m.network == "tcp" {
		return &net.TCPAddr{IP: m.dstAddr.AsSlice(), Port: 40000}
	}
	return &net.UDPAddr{IP: m.dstAddr.AsSlice(), Port: 40000}
}

func (m *MockResponseWriter) LocalAddr() net.Addr {
	if m.network == "tcp" {
		return &net.TCPAddr{IP: m.srcAddr.AsSlice(), Port: 53}
	}
	return &net.UDPAddr{IP: m.srcAddr.AsSlice(), Port: 53}
}

func (m *MockResponseWriter) Conn() net.Conn        { return nil }
func (m *MockResponseWriter) Close() error          { return nil }
func (m *MockResponseWriter) Session() *dns.Session { return nil }
func (m *MockResponseWriter) Hijack()               {}

// Response unpacks the captured reply.
func (m *MockResponseWriter) Response() (*dns.Msg, error) {
	if len(m.written) < 2 {
		return nil, errors.New("mockResponseWriter: no response written")
	}
	// Msg.WriteTo (used via io.Copy against a non-*net.UDPConn writer)
	// length-prefixes the packed message with a uint16, so strip those
	// two bytes before unpacking.
	msg := &dns.Msg{Data: m.written[2:]}
	if err := msg.Unpack(); err != nil {
		return nil, fmt.Errorf("mockResponseWriter: unpacking response: %w", err)
	}
	return msg, nil
}
