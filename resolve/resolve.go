package resolve

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsconf"
	"codeberg.org/miekg/dns/dnshttp"
	"github.com/capnspacehook/singleflight-generic"
	"golang.org/x/sync/semaphore"
	"golang.org/x/sys/unix"

	"github.com/capnspacehook/egress-eddie/types"
)

const (
	DNSQueryTimeout = 10 * time.Second

	resolvConfPath = "/etc/resolv.conf"
	numRetries     = 2
)

// DNSSender sends DNS requests and returns DNS responses.
type DNSSender interface {
	// SendRequest sends a DNS request and returns the response.
	SendRequest(ctx context.Context, req *dns.Msg) (resp *dns.Msg, err error)
	// TransportType returns the network protocol used to send DNS requests.
	TransportType() string
}

type semaphoreSender struct {
	sem    *semaphore.Weighted
	sender DNSSender
}

// NewSemaphoreSender returns a [DNSSender] that is limited by a
// semaphore. If weight is 0, the sender is returned unmodified.
func NewSemaphoreSender(sender DNSSender, weight uint) DNSSender {
	if weight == 0 {
		return sender
	}

	return &semaphoreSender{
		sem:    semaphore.NewWeighted(int64(weight)),
		sender: sender,
	}
}

func (s *semaphoreSender) SendRequest(ctx context.Context, req *dns.Msg) (resp *dns.Msg, err error) {
	if !s.sem.TryAcquire(1) {
		return nil, types.ErrLimitReached
	}
	defer s.sem.Release(1)

	return s.sender.SendRequest(ctx, req)
}

func (s *semaphoreSender) TransportType() string {
	return s.sender.TransportType()
}

type singleFlightSender struct {
	sf     *singleflight.Group[types.RequestInfo, *dns.Msg]
	sender DNSSender
}

// NewSingleFlightSender returns a [DNSSender] that will ensure that
// multiple calls with semantically equivalent requests only result in
// a single send of the DNS request, given that the requests come in
// while one is already in flight.
func NewSingleFlightSender(sender DNSSender) DNSSender {
	return &singleFlightSender{
		sf:     new(singleflight.Group[types.RequestInfo, *dns.Msg]),
		sender: sender,
	}
}

func (s *singleFlightSender) SendRequest(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	ri, err := types.NewRequestInfo(req)
	if err != nil {
		return nil, err
	}
	// clear the ID and lowercase the qname so semantically equivalent
	// requests are grouped together
	ri.ID = 0
	ri.Name = strings.ToLower(req.Question[0].Header().Name)

	resp, err, shared := s.sf.Do(ri, func() (*dns.Msg, error) {
		return s.sender.SendRequest(ctx, req)
	})
	if err != nil {
		return nil, err
	}

	if !shared {
		return resp, nil
	}

	// copy the response message to avoid callers causing races and
	// set the ID and qname to match the request
	respCopy := resp.Copy()
	respCopy.ID = req.ID
	// dns.Msg.Copy does a shallow copy, so we need to create new slices
	respCopy.Question = slices.Clone(req.Question)
	respCopy.Answer = cloneRRs(resp.Answer)
	respCopy.Ns = cloneRRs(resp.Ns)
	respCopy.Question[0].Header().Name = req.Question[0].Header().Name

	return respCopy, nil
}

func cloneRRs(rrs []dns.RR) []dns.RR {
	rrsCopy := make([]dns.RR, len(rrs))
	for i, rr := range rrs {
		rrsCopy[i] = rr.Clone()
	}
	return rrsCopy
}

func (s *singleFlightSender) TransportType() string {
	return s.sender.TransportType()
}

type standardSender struct {
	resolverAddrs []string

	network string
	client  *dns.Client
}

func NewUDPTCPSenders(resolverHost string) (DNSSender, DNSSender, error) {
	udpSender, err := newStandardSender(resolverHost, "udp", "")
	if err != nil {
		return nil, nil, err
	}

	// copy the UDP sender and change the network to avoid the duplicate
	// setup logic for the TCP sender
	//nolint:forcetypeassert
	tcpSender := *udpSender.(*standardSender)
	tcpSender.network = "tcp"
	return udpSender, &tcpSender, nil
}

func NewDoTSender(resolverHost, serverName string) (DNSSender, error) {
	return newStandardSender(resolverHost, "tls", serverName)
}

func newStandardSender(resolverHost string, network, serverName string) (DNSSender, error) {
	ur := standardSender{
		network: network,
		client:  dns.NewClient(),
	}
	ur.client.Dialer = newDialer()

	port := "53"
	if network == "tls" {
		ur.network = "tcp"
		ur.client.TLSConfig = &tls.Config{
			MinVersion:         tls.VersionTLS13,
			NextProtos:         dns.NextProtos,
			ServerName:         serverName,
			ClientSessionCache: tls.NewLRUClientSessionCache(0),
		}
		port = "853"
	}

	if resolverHost != "" {
		ur.resolverAddrs = []string{net.JoinHostPort(resolverHost, port)}
		return &ur, nil
	}

	conf, err := dnsconf.FromFile(resolvConfPath)
	if err != nil {
		return nil, err
	}
	if len(conf.Servers) == 0 {
		return nil, fmt.Errorf(`no DNS servers found in %s; specify a resolver with "resolverIP"`, resolvConfPath)
	}
	for _, server := range conf.Servers {
		_, err := netip.ParseAddr(server)
		if err != nil {
			return nil, err
		}

		ur.resolverAddrs = append(ur.resolverAddrs, net.JoinHostPort(server, port))
	}

	return &ur, nil
}

func (s *standardSender) SendRequest(ctx context.Context, req *dns.Msg) (resp *dns.Msg, err error) {
	for _, addr := range s.resolverAddrs {
		for range numRetries {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}

			resp, _, err = s.client.Exchange(ctx, req, s.network, addr)
			if err == nil {
				return resp, nil
			}
		}
	}

	return nil, err
}

func (s *standardSender) TransportType() string {
	return s.network
}

type dohSender struct {
	resolverURL string
	client      *http.Client
}

func NewDoHSender(resolverURL, serverName string) (DNSSender, error) {
	u, err := url.Parse(resolverURL)
	if err != nil {
		return nil, err
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return nil, err
	}

	port := 443
	if portStr := u.Port(); portStr != "" {
		p, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return nil, err
		}
		port = int(p)
	}
	addr := netip.AddrPortFrom(ip, uint16(port))

	dialer := newDialer()
	c := http.Client{
		Transport: &http.Transport{
			// ensure the IP is dialed directly
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp", addr.String())
			},
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS13,
				NextProtos:         dnshttp.NextProtos,
				ServerName:         serverName,
				ClientSessionCache: tls.NewLRUClientSessionCache(0),
			},
			ForceAttemptHTTP2: true,
		},
		// reject all redirects, DoH servers shouldn't do this
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("redirects are not allowed")
		},
		Timeout: DNSQueryTimeout,
	}

	return &dohSender{
		resolverURL: resolverURL,
		client:      &c,
	}, nil
}

func (d *dohSender) SendRequest(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	id := req.ID

	httpReq, err := dnshttp.NewRequest("GET", d.resolverURL, req)
	if err != nil {
		return nil, fmt.Errorf("creating DoH request: %w", err)
	}
	httpReq = httpReq.WithContext(ctx)
	httpResp, err := d.client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("sending DoH request: %w", err)
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH request failed with status code %d", httpResp.StatusCode)
	}

	resp, err := dnshttp.Response(httpResp)
	if err != nil {
		return nil, fmt.Errorf("reading DoH response: %w", err)
	}

	// dnshttp.NewRequest sets the message ID to zero, so we need to
	// set it back and make the response match the original request ID
	req.ID = id
	resp.ID = id

	return resp, nil
}

func (d *dohSender) TransportType() string {
	return "https"
}

func newDialer() *net.Dialer {
	return &net.Dialer{
		// matches miekg/dns's default transport settings
		Timeout:   5 * time.Second,
		KeepAlive: 3 * time.Second,
		// TODO: make configurable
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, 0xee)
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}
}
