package egresseddie

// NOTE: This file is mostly AI generated and was cleaned up and
// reviewed by a human.

import (
	"bytes"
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
	"github.com/google/nftables"
	"go.uber.org/zap"

	"github.com/capnspacehook/egress-eddie/utils"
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

	ErrRoundTrip = errors.New("written response does not round trip")

	defaultAddr = netip.MustParseAddr("127.0.0.1")
)

type MockEnforcer struct {
	logger   *zap.Logger
	beginErr error

	subEnforcers []*MockSubEnforcer
}

type MockSubEnforcer struct {
	name   string
	logger *zap.Logger

	ipv4 map[netip.Addr]uint32
	ipv6 map[netip.Addr]uint32
}

type MockEnforcerBatch struct{}

func NewMockEnforcer(logger *zap.Logger) *MockEnforcer {
	return &MockEnforcer{
		logger: logger,
	}
}

// SetErr injects an error to be returned by subsequent addIPs calls, or
// clears a previously injected one when err is nil. A failing enforcer must
// record nothing, so the injected error is returned before any IP is added.
func (m *MockEnforcer) SetBeginErr(err error) {
	m.beginErr = err
}

func (m *MockEnforcer) AddSubEnforcer(name string) (SubEnforcer, error) {
	se := &MockSubEnforcer{
		name:   name,
		logger: m.logger,
		ipv4:   make(map[netip.Addr]uint32),
		ipv6:   make(map[netip.Addr]uint32),
	}
	m.subEnforcers = append(m.subEnforcers, se)
	return se, nil
}

func (m *MockEnforcer) Begin() (EnforcerBatch, error) {
	if m.beginErr != nil {
		return nil, m.beginErr
	}
	return new(MockEnforcerBatch), nil
}

func (m *MockEnforcer) Len() (l int) {
	for _, se := range m.subEnforcers {
		l += se.Len()
	}
	return l
}

// Snapshot returns a copy of every IP added so far, keyed to its TTL. IPv4 and
// IPv6 keys never collide, so they're merged into one map.
func (m *MockEnforcer) Snapshot() map[netip.Addr]uint32 {
	out := make(map[netip.Addr]uint32, m.Len())
	for _, se := range m.subEnforcers {
		maps.Copy(out, se.ipv4)
		maps.Copy(out, se.ipv6)
	}
	return out
}

func (m *MockEnforcer) Clear() {
	for _, se := range m.subEnforcers {
		clear(se.ipv4)
		clear(se.ipv6)
	}
	m.beginErr = nil
}

func (m *MockSubEnforcer) Name() string {
	return m.name
}

func (m *MockSubEnforcer) IPv4Set() *nftables.Set {
	return nil
}

func (m *MockSubEnforcer) IPv6Set() *nftables.Set {
	return nil
}

func (m *MockSubEnforcer) Len() int {
	return len(m.ipv4) + len(m.ipv6)
}

func (m *MockSubEnforcer) Snapshot() map[netip.Addr]uint32 {
	out := make(map[netip.Addr]uint32, m.Len())
	maps.Copy(out, m.ipv4)
	maps.Copy(out, m.ipv6)
	return out
}

func (m *MockEnforcerBatch) Allow(subEnforcer SubEnforcer, ipsToAllow map[netip.Addr]uint32) error {
	se, ok := subEnforcer.(*MockSubEnforcer)
	if !ok {
		return fmt.Errorf("unexpected type for sub enforcer: %T", subEnforcer)
	}

	for ip, ttl := range ipsToAllow {
		if ttl == 0 {
			panic(fmt.Sprintf("enforcer: IP address %s added with a zero TTL", ip))
		}
		se.logger.Debug("allowing IP", zap.Stringer("ip", ip), zap.Uint32("ttl", ttl))

		if ip.Is4() {
			se.ipv4[ip] = ttl
		} else {
			se.ipv6[ip] = ttl
		}
	}

	return nil
}

func (m *MockEnforcerBatch) Commit() error {
	return nil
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
	resp := utils.DeepCloneMsg(m.resp)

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
	written := bytes.Clone(m.written[2:])
	msg := &dns.Msg{Data: bytes.Clone(written)}
	if err := msg.Unpack(); err != nil {
		return nil, fmt.Errorf("mockResponseWriter: unpacking response: %w", err)
	}

	// pack into a fresh buffer so the comparison isn't against itself
	msg.Data = nil
	if err := msg.Pack(); err != nil {
		return nil, fmt.Errorf("mockResponseWriter: %w: repacking written response: %w", ErrRoundTrip, err)
	}
	if !bytes.Equal(written, msg.Data) {
		return nil, fmt.Errorf("mockResponseWriter: %w: written response does not round trip:\nwritten: %x\nrepacked: %x", ErrRoundTrip, written, msg.Data)
	}

	return msg, nil
}
