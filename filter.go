package egresseddie

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"code.dny.dev/ssrf"
	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/pkg/pool"
	"github.com/google/nftables"
	"go.uber.org/zap"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"

	"github.com/capnspacehook/egress-eddie/resolve"
	"github.com/capnspacehook/egress-eddie/timedcache"
	"github.com/capnspacehook/egress-eddie/types"
)

const listPortSetName = "ee-listen-ports"

// this must be kept up to date with the type switches in
// validateDNSAnswers and handleAnswers
var (
	allowedRRTypes = []uint16{
		dns.TypeA,
		dns.TypeAAAA,
		dns.TypeCNAME,
		dns.TypeSRV,
		dns.TypeHTTPS,
		dns.TypeSVCB,
		dns.TypeMX,
	}

	globalRequestID atomic.Uint64
)

type DNSServer struct {
	filter filter

	udpSrv *dns.Server
	tcpSrv *dns.Server
}

type filter struct {
	opts *FilterOptions

	permissiveMode bool
	fullDNSLogging bool
	logger         *zap.Logger

	sem *semaphore.Weighted

	enforcer Enforcer

	udpSender      resolve.DNSSender
	tcpSender      resolve.DNSSender
	addrChecker    *ssrf.Guardian
	allowedTargets *timedcache.TimedCache[string, struct{}]
}

type Enforcer interface {
	// AddIPs allows the given IPv4 and IPv6 addresses with a timeout.
	AddIPs(logger *zap.Logger, ipv4ToAllow, ipv6ToAllow map[netip.Addr]uint32) error
}

type nftEnforcer struct {
	ipv4Set *nftables.Set
	ipv6Set *nftables.Set
}

func newNFTEnforcer(table *nftables.Table, filterName string) (*nftEnforcer, error) {
	v4Set, err := findOrCreateSet(table, filterName, false)
	if err != nil {
		return nil, err
	}
	v6Set, err := findOrCreateSet(table, filterName, true)
	if err != nil {
		return nil, err
	}

	return &nftEnforcer{
		ipv4Set: v4Set,
		ipv6Set: v6Set,
	}, nil
}

func (e *nftEnforcer) AddIPs(logger *zap.Logger, ipv4ToAllow, ipv6ToAllow map[netip.Addr]uint32) error {
	ipv4Elems := make([]nftables.SetElement, 0, len(ipv4ToAllow))
	for ip, ttl := range ipv4ToAllow {
		if ttl == 0 {
			return fmt.Errorf("IPv4 address %s has a zero TTL", ip)
		}

		ipv4Elems = append(ipv4Elems, nftables.SetElement{
			Key:     ip.AsSlice(),
			Timeout: time.Duration(ttl) * time.Second,
		})
		logger.Debug("adding IPv4 addr", zap.Stringer("ip", ip), zap.Duration("ttl", time.Duration(ttl)*time.Second))
	}
	ipv6Elems := make([]nftables.SetElement, 0, len(ipv6ToAllow))
	for ip, ttl := range ipv6ToAllow {
		if ttl == 0 {
			return fmt.Errorf("IPv6 address %s has a zero TTL", ip)
		}

		ipv6Elems = append(ipv6Elems, nftables.SetElement{
			Key:     ip.AsSlice(),
			Timeout: time.Duration(ttl) * time.Second,
		})
		logger.Debug("adding IPv6 addr", zap.Stringer("ip", ip), zap.Duration("ttl", time.Duration(ttl)*time.Second))
	}

	nft, err := nftables.New()
	if err != nil {
		return fmt.Errorf("creating nftables connection: %w", err)
	}
	if err := nft.SetAddElements(e.ipv4Set, ipv4Elems); err != nil {
		return fmt.Errorf("creating IPv4 elements: %w", err)
	}
	if err := nft.SetAddElements(e.ipv6Set, ipv6Elems); err != nil {
		return fmt.Errorf("creating IPv6 elements: %w", err)
	}
	if err := nft.Flush(); err != nil {
		return fmt.Errorf("setting nftables set elements: %w", err)
	}

	return nil
}

func ListenAndFilter(ctx context.Context, logger *zap.Logger, config *Config, permissiveMode bool, fullDNSLogging bool) error {
	servers, err := CreateServers(logger, config, permissiveMode, fullDNSLogging)
	if err != nil {
		return err
	}
	defer CloseServers(servers)

	return serveAll(ctx, logger, servers)
}

// CreateServers initializes a UDP and TCP filter DNS server for every
// filter in config; none are started.
func CreateServers(logger *zap.Logger, config *Config, permissiveMode, fullDNSLogging bool) ([]*DNSServer, error) {
	udpSender := config.sender
	tcpSender := config.sender
	if config.sender == nil {
		if config.ResolveWithDoT {
			dotSender, err := resolve.NewDoTSender(config.ResolverIP, config.TLSServerName)
			if err != nil {
				return nil, err
			}
			dotSender = resolve.NewSemaphoreSender(dotSender, *config.MaxUpstreamRequests)
			// group semantically equivalent together to prevent spurious
			// TLS handshakes and round trips
			dotSender = resolve.NewSingleFlightSender(dotSender)
			udpSender = dotSender
			tcpSender = dotSender
		} else if config.ResolveWithDoH {
			dohSender, err := resolve.NewDoHSender(config.DoHURL, config.TLSServerName)
			if err != nil {
				return nil, err
			}
			dohSender = resolve.NewSemaphoreSender(dohSender, *config.MaxUpstreamRequests)
			udpSender = dohSender
			tcpSender = dohSender
		} else {
			var err error
			udpSender, tcpSender, err = resolve.NewUDPTCPSenders(config.ResolverIP)
			if err != nil {
				return nil, err
			}
			// assign separate semaphores for UDP and TCP senders to
			// prevent port exhaustion for their respective protocols
			udpSender = resolve.NewSemaphoreSender(udpSender, *config.MaxUpstreamRequests)
			tcpSender = resolve.NewSemaphoreSender(tcpSender, *config.MaxUpstreamRequests)
		}
	}

	// build the enforcer factory, skipping all real nftables setup when a
	// creator was injected
	newEnforcer := config.enforcerCreator
	if newEnforcer == nil {
		nft, err := nftables.New()
		if err != nil {
			return nil, fmt.Errorf("creating nftables connection: %w", err)
		}
		table, err := nft.ListTableOfFamily(config.TableName, nftables.TableFamilyINet)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) {
				return nil, fmt.Errorf("specified nftables table %q does not exist", config.TableName)
			}
			return nil, fmt.Errorf("finding nftables inet table %q: %w", config.TableName, err)
		}
		if err := createPortSet(config, nft, table); err != nil {
			return nil, err
		}
		newEnforcer = func(opts *FilterOptions) (Enforcer, error) {
			return newNFTEnforcer(table, opts.Name)
		}
	}

	servers := make([]*DNSServer, 0, len(config.Filters))
	for _, opts := range config.Filters {
		enf, err := newEnforcer(&opts)
		if err != nil {
			CloseServers(servers)
			return nil, err
		}
		srv, err := createServer(logger, &opts, enf, permissiveMode, fullDNSLogging, udpSender, tcpSender)
		if err != nil {
			CloseServers(servers)
			return nil, err
		}
		servers = append(servers, srv)
	}

	return servers, nil
}

func serveAll(ctx context.Context, logger *zap.Logger, servers []*DNSServer) error {
	group, ctx := errgroup.WithContext(ctx)
	for _, srv := range servers {
		udpLogger := srv.filter.logger.With(zap.String("proto", "udp"))
		group.Go(func() error {
			return serve(ctx, udpLogger, srv.udpSrv)
		})
		tcpLogger := srv.filter.logger.With(zap.String("proto", "tcp"))
		group.Go(func() error {
			return serve(ctx, tcpLogger, srv.tcpSrv)
		})
	}

	logger.Info("started filtering")

	return group.Wait()
}

// Name returns the name of the filter this server serves.
func (d *DNSServer) Name() string {
	return d.filter.opts.Name
}

func (d *DNSServer) Handler() dns.Handler {
	return &d.filter
}

func CloseServers(servers []*DNSServer) {
	for _, srv := range servers {
		srv.close()
	}
}

func createServer(logger *zap.Logger, opts *FilterOptions, enf Enforcer, permissiveMode, fullDNSLogging bool, udpSender, tcpSender resolve.DNSSender) (*DNSServer, error) {
	filterLogger := logger.With(zap.String("filter.name", opts.Name))
	f := filter{
		opts:           opts,
		permissiveMode: permissiveMode,
		fullDNSLogging: fullDNSLogging,
		logger:         filterLogger,
		enforcer:       enf,
		udpSender:      udpSender,
		tcpSender:      tcpSender,
		allowedTargets: timedcache.New[string, struct{}](filterLogger),
	}
	if *opts.MaxInFlightRequests > 0 {
		f.sem = semaphore.NewWeighted(int64(*opts.MaxInFlightRequests))
	}

	var allowedIPv4Prefixes []netip.Prefix
	var allowedIPv6Prefixes []netip.Prefix
	for _, prefix := range f.opts.AllowedAnswerCIDRs {
		if prefix.Addr().Is4() {
			allowedIPv4Prefixes = append(allowedIPv4Prefixes, prefix)
		} else {
			allowedIPv6Prefixes = append(allowedIPv6Prefixes, prefix)
		}
	}

	disallowedIPv4Prefixes := slices.Clone(ssrf.IPv4DeniedPrefixes)
	disallowedIPv6Prefixes := slices.Clone(ssrf.IPv6DeniedPrefixes)
	for _, prefix := range f.opts.DisallowedAnswerCIDRs {
		if prefix.Addr().Is4() {
			disallowedIPv4Prefixes = append(disallowedIPv4Prefixes, prefix)
		} else {
			disallowedIPv6Prefixes = append(disallowedIPv6Prefixes, prefix)
		}
	}

	f.addrChecker = ssrf.New(
		ssrf.WithAllowedV4Prefixes(allowedIPv4Prefixes...),
		ssrf.WithAllowedV6Prefixes(allowedIPv6Prefixes...),
		ssrf.WithDeniedV4Prefixes(disallowedIPv4Prefixes...),
		ssrf.WithDeniedV6Prefixes(disallowedIPv6Prefixes...),
	)

	srv := DNSServer{
		filter: f,
	}

	var err error
	srv.udpSrv, err = f.newServer(opts.ListenPort, "udp", 0)
	if err != nil {
		return nil, err
	}
	srv.tcpSrv, err = f.newServer(opts.ListenPort, "tcp", *f.opts.MaxTCPConnections)
	if err != nil {
		return nil, err
	}

	return &srv, nil
}

func (d *DNSServer) close() {
	d.filter.allowedTargets.Stop()
}

func (f *filter) newServer(listenPort uint16, network string, maxTCPConns uint) (*dns.Server, error) {
	srv := dns.NewServer()
	srv.Addr = ":" + strconv.FormatUint(uint64(listenPort), 10)
	srv.Net = network
	srv.UDPSize = dns.DefaultMsgSize
	srv.MsgPool = pool.New(srv.UDPSize)

	// Uncomment when https://codeberg.org/miekg/dns/issues/928 is fixed.
	// Also use ListenFunc when https://codeberg.org/miekg/dns/issues/927 is fixed.
	// Limit the number of TCP connections if configured
	// if network == "tcp" && maxTCPConns > 0 {
	// 	l, err := net.Listen("tcp", srv.Addr)
	// 	if err != nil {
	// 		return nil, fmt.Errorf("creating TCP listener: %w", err)
	// 	}
	// 	srv.Listener = netutil.LimitListener(l, int(maxTCPConns))
	// }

	srv.MsgInvalidFunc = f.handleInvalidMsg
	srv.MsgAcceptFunc = f.handleMsgAccept
	srv.Handler = f

	return srv, nil
}

func serve(ctx context.Context, logger *zap.Logger, srv *dns.Server) error {
	started := make(chan struct{})
	srv.NotifyStartedFunc = func(_ context.Context) { close(started) }

	serveErrorC := make(chan error, 1)
	go func() {
		err := srv.ListenAndServe()
		if err != nil {
			logger.Error("serving", zap.Error(err))
		}
		serveErrorC <- err
	}()

	select {
	case err := <-serveErrorC:
		return err
	case <-started:
	}

	select {
	case err := <-serveErrorC:
		return err
	case <-ctx.Done():
	}

	// give a small window to finish handling in-flight requests
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	logger.Info("shutting down")
	srv.Shutdown(ctx)

	return <-serveErrorC
}

func createPortSet(config *Config, nft *nftables.Conn, table *nftables.Table) error {
	elems := make([]nftables.SetElement, 0, len(config.Filters))
	for _, opt := range config.Filters {
		elems = append(elems, nftables.SetElement{
			Key: binary.BigEndian.AppendUint16(nil, opt.ListenPort),
		})
	}

	set, err := nft.GetSetByName(table, listPortSetName)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			set = &nftables.Set{
				Name:     listPortSetName,
				Table:    table,
				Constant: true,
				KeyType:  nftables.TypeInetService,
			}
			if err := nft.AddSet(set, elems); err != nil {
				return fmt.Errorf("creating elements for listen port set %q: %w", listPortSetName, err)
			}
		} else {
			return fmt.Errorf("getting listen port set %q: %w", listPortSetName, err)
		}
	} else {
		// remove existing elements from set if it exists to prevent
		// stale ports from a previous config from sticking around
		nft.FlushSet(set)
		if err := nft.SetAddElements(set, elems); err != nil {
			return fmt.Errorf("creating elements for listen port set %q: %w", listPortSetName, err)
		}
	}

	if err := nft.Flush(); err != nil {
		return fmt.Errorf("adding elements to listen port set %q: %w", listPortSetName, err)
	}

	return nil
}

func findOrCreateSet(table *nftables.Table, filterName string, ipv6 bool) (*nftables.Set, error) {
	nft, err := nftables.New()
	if err != nil {
		return nil, fmt.Errorf("creating nftables connection: %w", err)
	}

	setName := filterName
	var keyType nftables.SetDatatype
	if ipv6 {
		setName += "-v6"
		keyType = nftables.TypeIP6Addr
	} else {
		setName += "-v4"
		keyType = nftables.TypeIPAddr
	}

	var needCreate bool
	set, err := nft.GetSetByName(table, setName)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			set = &nftables.Set{
				Table:      table,
				Name:       setName,
				KeyType:    keyType,
				HasTimeout: true,
			}
			if err := nft.AddSet(set, []nftables.SetElement{}); err != nil {
				return nil, fmt.Errorf("creating set %q: %w", setName, err)
			}
			needCreate = true
		} else {
			return nil, fmt.Errorf("getting set %q: %w", setName, err)
		}
	}

	if !needCreate {
		if !set.HasTimeout {
			return nil, fmt.Errorf("set %q has no timeout", setName)
		}
		if set.KeyType != keyType {
			return nil, fmt.Errorf("set %q has wrong key type", setName)
		}
		if set.Interval {
			return nil, fmt.Errorf("set %q has interval", setName)
		}
		if set.IsMap {
			return nil, fmt.Errorf("set %q is a map", setName)
		}

		return set, nil
	}

	if err := nft.Flush(); err != nil {
		return nil, fmt.Errorf("creating set %q: %w", setName, err)
	}

	return set, nil
}

func (f *filter) handleInvalidMsg(req *dns.Msg, err error) {
	f.logger.Warn("invalid DNS message", zap.Error(err))
}

func (f *filter) handleMsgAccept(m *dns.Msg) dns.MsgAcceptAction {
	return dns.MsgAccept
}

func (f *filter) newErrorGate() *errorGate {
	return &errorGate{permissive: f.permissiveMode}
}

func (f *filter) finalError(errGate *errorGate) error {
	if f.permissiveMode && !errGate.empty() {
		return disallowedError(errGate)
	}
	return nil
}

func (f *filter) ServeDNS(ctx context.Context, w dns.ResponseWriter, req *dns.Msg) {
	dstAddr, err := netAddrToAddrPort(w.RemoteAddr())
	if err != nil {
		err := fmt.Errorf("converting remote address: %w", err)
		f.logger.Warn("failed to handle request", f.dropErrorFields(err, req)...)
		return
	}
	id := strconv.FormatUint(globalRequestID.Add(1), 16)
	logger := f.logger.With(zap.String("id", id), zap.Stringer("conn.src", dstAddr))

	f.handleRequest(ctx, logger, w, req)
}

func (f *filter) handleRequest(ctx context.Context, logger *zap.Logger, w dns.ResponseWriter, req *dns.Msg) {
	logger.Info("received request", dnsFields(req, f.fullDNSLogging)...)

	isUDP := dnsutil.Network(w) == "udp"
	resp, err := f.forwardRequest(ctx, logger, req, isUDP)
	if err != nil {
		var rcode uint16
		if filterErr, ok := errors.AsType[filterError](err); ok {
			if filterErr.serveFail {
				if resp != nil {
					logger.Warn("failed to handle response", f.dropErrorFields(err, resp)...)
				} else {
					logger.Warn("failed to handle request", f.dropErrorFields(err, req)...)
				}
				if errors.Is(err, types.ErrLimitReached) {
					// if we've reached a limit don't return a SRVFAIL
					// which will likely cause the client to immediately
					// retry, exacerbating things
					return
				}

				// if this an error on our part let the client know
				rcode = dns.RcodeServerFailure
			} else {
				if resp != nil {
					logger.Info("response rejected", f.dropReasonFields(err, resp)...)
				} else {
					logger.Info("request rejected", f.dropReasonFields(err, req)...)
				}

				// if the request is malformed let the client know
				// unless the disallowed action is to drop, then honor
				// that
				if resp == nil && f.opts.action != drop && errors.Is(filterErr, errMalformed) {
					rcode = dns.RcodeFormatError
				} else {
					switch f.opts.action {
					case drop:
						return
					case refuseRcode:
						rcode = dns.RcodeRefused
					case nxdomainRcode:
						rcode = dns.RcodeNameError
					}
				}
			}
		} else {
			// all errors from forwardRequest should be filterError so
			// this should never happen but handle it just in case
			logger.Error("unknown error", zap.Error(err))
			rcode = dns.RcodeServerFailure
		}

		// send the response we have through if we're in permissive mode,
		// but create a response if we don't have one
		if !f.permissiveMode || resp == nil {
			resp = createResponse(req, rcode)
		}
	}
	logger.Info("sending response", dnsFields(resp, f.fullDNSLogging)...)

	if _, err := io.Copy(w, resp); err != nil {
		logger.Warn("failed to send response", f.dropErrorFields(err, resp)...)
		return
	}

	logger.Debug("handled request")
}

func (f *filter) forwardRequest(ctx context.Context, logger *zap.Logger, req *dns.Msg, isUDP bool) (resp *dns.Msg, err error) {
	if f.sem != nil {
		if !f.sem.TryAcquire(1) {
			return nil, serveFailError(types.ErrLimitReached)
		}
		defer f.sem.Release(1)
	}

	errGate := f.newErrorGate()
	ri, err := f.validateRequest(req)
	if err != nil && errGate.stop(err) {
		return nil, disallowedError(err)
	}

	var udpUpstream bool
	sender := f.tcpSender
	if isUDP {
		sender = f.udpSender
		udpUpstream = sender.TransportType() == "udp"
	}

	if udpUpstream {
		// randomize the ID and question name, this will help detect
		// blind spoofing attempts if we're forwarding over UDP
		randomizeRequest(&ri, req)
	}
	var reqRespReset bool
	defer func() {
		if udpUpstream && !reqRespReset {
			restoreRequestResponse(ri, req, resp)
		}
	}()

	if err := prepareForwardRequest(req, isUDP); err != nil {
		return nil, serveFailError(err)
	}

	logger.Debug("forwarding request", dnsFields(req, f.fullDNSLogging)...)
	resp, err = sender.SendRequest(ctx, req)
	if err != nil {
		return nil, serveFailError(err)
	}
	logger.Debug("received response", dnsFields(resp, f.fullDNSLogging)...)

	ipv4ToAllow, ipv6ToAllow, allowedTargets, err := f.validateResponse(ri, resp, udpUpstream)
	if err != nil && errGate.stop(err) {
		return resp, disallowedError(err)
	}

	if udpUpstream {
		// restore the request and response IDs and names so logs will be
		// accurate and callers can match the request to the response
		restoreRequestResponse(ri, req, resp)
		reqRespReset = true
	}

	if err := f.prepareResponse(ri, req, resp, isUDP); err != nil {
		return resp, serveFailError(err)
	}
	// don't handle answers if the response is not success
	if resp.Rcode != dns.RcodeSuccess {
		return resp, f.finalError(errGate)
	}

	if err := f.handleAnswers(ipv4ToAllow, ipv6ToAllow, allowedTargets); err != nil {
		return resp, serveFailError(err)
	}

	return resp, f.finalError(errGate)
}

func (f *filter) validateRequest(dnsMsg *dns.Msg) (types.RequestInfo, error) {
	if len(dnsMsg.Question) == 0 {
		return types.RequestInfo{}, fmt.Errorf("%w: no questions in request", errMalformed)
	} else if dnsMsg.Response || len(dnsMsg.Answer) > 0 || len(dnsMsg.Ns) > 0 {
		return types.RequestInfo{}, fmt.Errorf("%w: response sent as request", errMalformed)
	}
	ri, err := types.NewRequestInfo(dnsMsg)
	if err != nil {
		return types.RequestInfo{}, fmt.Errorf("%w: %w", errMalformed, err)
	}

	errGate := f.newErrorGate()
	// drop DNS requests with more than one question; this is
	// disallowed by RFC 9619: https://www.rfc-editor.org/info/rfc9619/#name-security-considerations
	if len(dnsMsg.Question) > 1 {
		if errGate.stop(fmt.Errorf("%d questions present in request, expected 1", len(dnsMsg.Question))) {
			return ri, errGate
		}
	}
	if len(dnsMsg.Extra) > 0 {
		if errGate.stop(errors.New("additional records present in request")) {
			return ri, errGate
		}
	}

	if ri.Opcode != dns.OpcodeQuery {
		if errGate.stop(fmt.Errorf("question opcode %s is not QUERY", opcodeToString(ri.Opcode))) {
			return ri, errGate
		}
	}
	if ri.Class != dns.ClassINET {
		if errGate.stop(fmt.Errorf("question class %s is not INET", classToString(ri.Class))) {
			return ri, errGate
		}
	}
	if !slices.Contains(allowedRRTypes, ri.Type) {
		if errGate.stop(fmt.Errorf("question type %s is not allowed", rrTypeToString(ri.Type))) {
			return ri, errGate
		}
	}

	ok, err := f.validateName(ri.Type, ri.Name)
	if err != nil {
		if errGate.stop(fmt.Errorf("validating domain name %q in question: %w", ri.Name, err)) {
			return ri, errGate
		}
	}
	if !ok && err == nil {
		if errGate.stop(fmt.Errorf("domain name %q in question is not allowed", ri.Name)) {
			return ri, errGate
		}
	}

	return ri, errGate.result()
}

func randomizeRequest(ri *types.RequestInfo, req *dns.Msg) {
	ri.OriginalID = req.ID
	ri.OriginalName = req.Question[0].Header().Name
	ri.ID = dns.ID()
	ri.Name = dnsutil.Randomize(ri.Name)

	req.ID = ri.ID
	req.Question[0].Header().Name = ri.Name
}

func restoreRequestResponse(ri types.RequestInfo, req, resp *dns.Msg) {
	// restore the original ID and name so details in the logs are
	// accurate to the original request
	req.ID = ri.OriginalID
	// the request should be validated already so this is safe
	req.Question[0].Header().Name = ri.OriginalName

	if resp != nil {
		// the response may not be validated so check just in case
		if len(resp.Question) == 0 || resp.Question[0].Header() == nil {
			return
		}

		// restore the ID and name originally in the request so clients
		// can match the request to the response correctly
		resp.ID = ri.OriginalID
		resp.Question[0].Header().Name = ri.OriginalName
		resp.Data = resp.Data[:0]
	}
}

func prepareForwardRequest(req *dns.Msg, udp bool) error {
	// set the DNSSEC flag to false so DNSSEC records won't be sent in
	// a response which we will reject
	req.Security = false
	// EDNS is hop-by-hop, we don't want client's EDNS options passing
	// through to the server as they could be used to leak information
	// and they don't need to be passed through
	req.Pseudo = req.Pseudo[:0]
	if udp {
		// Clamp the message size to a reasonable value
		req.UDPSize = min(max(req.UDPSize, dns.MinMsgSize), dns.DefaultMsgSize)
	} else {
		req.UDPSize = 0
	}

	if err := req.Pack(); err != nil {
		return fmt.Errorf("packing request: %w", err)
	}

	return nil
}

func (f *filter) validateResponse(reqInfo types.RequestInfo, resp *dns.Msg, udpUpstream bool) (map[netip.Addr]uint32, map[netip.Addr]uint32, map[string]uint32, error) {
	errGate := f.newErrorGate()

	// validate the response and compare it to the request
	if err := f.compareReqResp(reqInfo, resp, udpUpstream); err != nil {
		if errGate.stop(err) {
			return nil, nil, nil, errGate
		}
	}

	// allow DNS response if there are no answers or the response code
	// isn't success; in this case the answers will be stripped so we
	// don't need to validate them
	if len(resp.Answer) == 0 || resp.Rcode != dns.RcodeSuccess {
		return nil, nil, nil, errGate.result()
	}

	// validate all DNS answer owner names before adding any
	// IPs or domains any allowed lists
	ipv4ToAllow, ipv6ToAllow, allowedTargets, err := f.validateAnswers(reqInfo, resp)
	if err != nil {
		if errGate.stop(err) {
			return nil, nil, nil, errGate
		}
	}

	return ipv4ToAllow, ipv6ToAllow, allowedTargets, errGate.result()
}

func (f *filter) compareReqResp(reqInfo types.RequestInfo, resp *dns.Msg, udpUpstream bool) error {
	if len(resp.Question) == 0 {
		return fmt.Errorf("%w: no questions in response", errMalformed)
	}
	if len(resp.Question) > 1 {
		// drop DNS responses with more than one question; this is
		// disallowed by RFC 9619: https://www.rfc-editor.org/info/rfc9619/#name-security-considerations
		return fmt.Errorf("%d questions in response, expected 1", len(resp.Question))
	}
	if reqInfo.ID != resp.ID {
		return errors.New("request and response IDs do not match")
	}
	if !resp.Response {
		return errors.New("request sent as response")
	}

	// the response question should match the request's question
	respQ := resp.Question[0]
	respQHdr := respQ.Header()
	if respQHdr == nil {
		return fmt.Errorf("%w: response question header is nil", errMalformed)
	}
	qType := dns.RRToType(respQ)

	if reqInfo.Type != qType {
		return fmt.Errorf("request and response question types do not match: %s != %s", rrTypeToString(reqInfo.Type), rrTypeToString(qType))
	} else if reqInfo.Opcode != resp.Opcode {
		return fmt.Errorf("request and response question opcodes do not match: %s != %s", opcodeToString(reqInfo.Opcode), opcodeToString(resp.Opcode))
	} else if reqInfo.Class != respQHdr.Class {
		return fmt.Errorf("request and response question classes do not match: %s != %s", classToString(reqInfo.Class), classToString(respQHdr.Class))
	}

	// if we sent the response upstream over UDP the case was randomized
	// in the question name and we want to match exactly; otherwise the
	// case must be matched case insensitively
	if udpUpstream && reqInfo.Name != respQHdr.Name {
		return fmt.Errorf("request and response question names do not match: %s != %s", reqInfo.Name, respQHdr.Name)
	} else if !strings.EqualFold(reqInfo.Name, respQHdr.Name) {
		return fmt.Errorf("request and response question names do not match: %s != %s", reqInfo.Name, respQHdr.Name)
	}

	return nil
}

func (f *filter) validateAnswers(reqInfo types.RequestInfo, resp *dns.Msg) (ipv4ToAllow, ipv6ToAllow map[netip.Addr]uint32, allowedTargets map[string]uint32, err error) {
	errGate := f.newErrorGate()
	ipv4ToAllow = make(map[netip.Addr]uint32)
	ipv6ToAllow = make(map[netip.Addr]uint32)
	allowedTargets = make(map[string]uint32)

	for _, a := range resp.Answer {
		h := a.Header()
		if h == nil {
			if errGate.stop(fmt.Errorf("%w: answer header is nil", errMalformed)) {
				return ipv4ToAllow, ipv6ToAllow, allowedTargets, errGate
			}
		}

		if h.Class != reqInfo.Class {
			if errGate.stop(fmt.Errorf("answer RR class does not match request class: %s != %s", classToString(h.Class), classToString(reqInfo.Class))) {
				return ipv4ToAllow, ipv6ToAllow, allowedTargets, errGate
			}
		}
		ansRRType := dns.RRToType(a)
		if !slices.Contains(allowedRRTypes, ansRRType) {
			if errGate.stop(fmt.Errorf("disallowed RR type %s for answer", rrTypeToString(ansRRType))) {
				return ipv4ToAllow, ipv6ToAllow, allowedTargets, errGate
			}
		}

		// if the owner name matches the question name it's safe to
		// gate on the question's RR type for prefix stripping; this
		// allows CNAME responses with prefix labels from SRV requests
		// for example
		rrType := ansRRType
		if strings.EqualFold(reqInfo.Name, h.Name) {
			rrType = reqInfo.Type
		}
		// if the owner name is a target from a previously allowed RR
		// it's safe to allow it
		if _, ok := allowedTargets[PrepareDomainName(h.Name)]; !ok {
			ok, err := f.validateName(rrType, h.Name)
			if err != nil {
				if errGate.stop(fmt.Errorf("validating owner domain name %q in answer of RR type %s: %w", h.Name, rrTypeToString(ansRRType), err)) {
					return ipv4ToAllow, ipv6ToAllow, allowedTargets, errGate
				}
			}
			if !ok {
				if errGate.stop(fmt.Errorf("owner domain name %q in answer of RR type %s is not allowed", h.Name, rrTypeToString(ansRRType))) {
					return ipv4ToAllow, ipv6ToAllow, allowedTargets, errGate
				}
			}
		}

		// ensure all target answers are allowed
		// types here must match allowedRRTypes slice
		var emptyTarget bool
		var target string
		switch answer := a.(type) {
		case *dns.A:
			emptyTarget = true
			if !answer.Addr.Is4() {
				if errGate.stop(fmt.Errorf("IP address %s in A answer is not an IPv4 address", answer.Addr)) {
					return ipv4ToAllow, ipv6ToAllow, allowedTargets, errGate
				}
			}
			if err := f.addrChecker.SafeAddr(answer.Addr); err != nil {
				if errGate.stop(fmt.Errorf("IP address in A answer: %w", err)) {
					return ipv4ToAllow, ipv6ToAllow, allowedTargets, errGate
				}
			}
			ipv4ToAllow[answer.Addr] = f.clampTTL(answer.Hdr.TTL)
		case *dns.AAAA:
			emptyTarget = true
			if !answer.Addr.Is6() {
				if errGate.stop(fmt.Errorf("IP address %s in AAAA answer is not an IPv6 address", answer.Addr)) {
					return ipv4ToAllow, ipv6ToAllow, allowedTargets, errGate
				}
			}
			if answer.Addr.Is4In6() {
				if errGate.stop(fmt.Errorf("IP address %s in AAAA answer is an IPv4-mapped IPv6 address", answer.Addr)) {
					return ipv4ToAllow, ipv6ToAllow, allowedTargets, errGate
				}
			}
			if err := f.addrChecker.SafeAddr(answer.Addr); err != nil {
				if errGate.stop(fmt.Errorf("IP address in AAAA answer: %w", err)) {
					return ipv4ToAllow, ipv6ToAllow, allowedTargets, errGate
				}
			}
			ipv6ToAllow[answer.Addr] = f.clampTTL(answer.Hdr.TTL)
		case *dns.CNAME:
			target = answer.Target
		case *dns.SRV:
			target = answer.Target
		case *dns.HTTPS:
			target = answer.Target
		case *dns.SVCB:
			target = answer.Target
		case *dns.MX:
			target = answer.Mx
		default:
			// allowed RR type that we don't check
		}

		ttl := f.clampTTL(a.Header().TTL)
		a.Header().TTL = ttl

		if emptyTarget || target == "." {
			continue
		}

		ok, err := f.targetAllowed(target)
		if err != nil {
			if errGate.stop(fmt.Errorf("validating target %q in answer of RR type %s: %w", target, rrTypeToString(rrType), err)) {
				return ipv4ToAllow, ipv6ToAllow, allowedTargets, errGate
			}
		}
		if !ok && err == nil {
			if errGate.stop(fmt.Errorf("target domain name %q in answer is not allowed", target)) {
				return ipv4ToAllow, ipv6ToAllow, allowedTargets, errGate
			}
		}
		allowedTargets[PrepareDomainName(target)] = ttl
	}

	return ipv4ToAllow, ipv6ToAllow, allowedTargets, errGate.result()
}

func (f *filter) validateName(qtype uint16, name string) (bool, error) {
	// strip prefix labels from appropriate question types, ex a domain
	// for a SRV record might begin with '_https._tcp'
	var strippedName string
	switch qtype {
	case dns.TypeSRV:
		s, labelsStripped := StripPrefixLabels(name)
		if labelsStripped < 2 {
			return false, errors.New("not enough prefix labels")
		} else if labelsStripped > 2 {
			return false, errors.New("too many prefix labels")
		}
		strippedName = s
	case dns.TypeHTTPS:
		s, labelsStripped := StripPrefixLabels(name)
		if labelsStripped != 0 && labelsStripped != 2 {
			return false, errors.New("unexpected number of prefix labels")
		}
		strippedName = s
	case dns.TypeSVCB:
		s, labelsStripped := StripPrefixLabels(name)
		if labelsStripped == 0 {
			return false, errors.New("no prefix labels")
		} else if labelsStripped > 2 {
			return false, errors.New("too many prefix labels")
		}
		strippedName = s
	default:
		strippedName = name
	}

	if ok, err := f.domainAllowed(strippedName); !ok || err != nil {
		return false, err
	}

	return true, nil
}

// domainAllowed checks if a domain name from a question or an owner
// name from an answer is allowed by the filter.
func (f *filter) domainAllowed(domain string) (bool, error) {
	return f.domainNameAllowed(domain, false)
}

// targetAllowed checks if a domain name from specific answer RRs that
// specify targets is allowed by the filter.
func (f *filter) targetAllowed(target string) (bool, error) {
	// allow root labels, they're used in HTTPS and other RRs and are
	// harmless to allow
	if target == "." {
		return true, nil
	}

	return f.domainNameAllowed(target, true)
}

func (f *filter) domainNameAllowed(domain string, isTarget bool) (bool, error) {
	err := ValidDomainName(domain)
	if err != nil {
		return false, err
	}

	// if all domains are allowed we don't need to check anything else
	if f.opts.AllowAllDomains {
		return true, nil
	}

	lowerDomain := PrepareDomainName(domain)
	f.logger.Debug("checking if domain is allowed", zap.String("domain", lowerDomain))

	for _, matcher := range f.opts.allowedDomainMatchers {
		if matcher.Match(lowerDomain) {
			return true, nil
		}
	}

	// if the domain name is a target, check if it's allowed by any of
	// the allowed targets matchers or if already exists as an
	// additional allowed domain
	if isTarget {
		for _, matcher := range f.opts.allowedTargetMatchers {
			if matcher.Match(lowerDomain) {
				return true, nil
			}
		}
	}

	return f.allowedTargets.Exists(lowerDomain), nil
}

func (f *filter) clampTTL(secs uint32) uint32 {
	return min(max(secs, f.opts.minTTLSecs), f.opts.maxTTLSecs)
}

// handleAnswers allows IPs and domains in answers of a DNS response;
// this should not be called until the DNS response is fully validated.
// TODO: add matched domains in comments
func (f *filter) handleAnswers(ipv4ToAllow, ipv6ToAllow map[netip.Addr]uint32, allowedTargets map[string]uint32) error {
	if len(ipv4ToAllow) == 0 && len(ipv6ToAllow) == 0 {
		f.addAllowedTargets(allowedTargets)
		return nil
	}

	if err := f.enforcer.AddIPs(f.logger, ipv4ToAllow, ipv6ToAllow); err != nil {
		return err
	}

	f.addAllowedTargets(allowedTargets)

	return nil
}

func (f *filter) addAllowedTargets(allowedTargets map[string]uint32) {
	for target, ttl := range allowedTargets {
		f.allowedTargets.Add(target, time.Duration(ttl)*time.Second)
	}
}

func (f *filter) prepareResponse(reqInfo types.RequestInfo, req, resp *dns.Msg, isUDP bool) error {
	f.stripResponse(reqInfo, resp)

	if isUDP {
		if err := resp.Pack(); err != nil {
			return fmt.Errorf("packing response: %w", err)
		}

		// truncate the response if needed; this shouldn't happen when we're
		// serving DNS over UDP as the resolver should handle truncation
		// correctly, but always check just in case
		maxSize := cmp.Or(req.UDPSize, dns.MinMsgSize)
		if len(resp.Data) > int(maxSize) {
			dnsutil.Truncate(resp)
			if err := resp.Pack(); err != nil {
				return fmt.Errorf("packing response: %w", err)
			}
		}
	} else {
		if err := resp.Pack(); err != nil {
			return fmt.Errorf("packing response: %w", err)
		}
	}

	return nil
}

func (f *filter) stripResponse(reqInfo types.RequestInfo, resp *dns.Msg) {
	// strip additional records, they aren't required and could be used
	// as a covert channel
	resp.Extra = resp.Extra[:0]
	resp.Pseudo = resp.Pseudo[:0]

	if resp.Rcode == dns.RcodeSuccess {
		// if the response is successful no authority records are
		// required so strip it as well
		resp.Ns = resp.Ns[:0]
		return
	} else {
		// if the response does not have a success rcode, strip answers that
		// the client doesn't need to know about; a response with a non
		// success rcode and answers is legal, for instance a CNAME chain
		// ending with a dead target should return NXDOMAIN
		resp.Answer = resp.Answer[:0]
	}
	if len(resp.Ns) == 0 {
		return
	}

	qname := resp.Question[0].Header().Name
	strippedNS := make([]dns.RR, 0, len(resp.Ns))
	for _, rr := range resp.Ns {
		// skip any non-SOA records, SOA records that have a different
		// class than the request, and SOA records that aren't an
		// ancestor of the request's question name
		soa, ok := rr.(*dns.SOA)
		if !ok || soa.Hdr.Class != reqInfo.Class || !dnsutil.IsBelow(soa.Hdr.Name, qname) {
			continue
		}

		soa.Hdr.TTL = f.clampTTL(soa.Hdr.TTL)
		soa.Minttl = f.clampTTL(soa.Minttl)

		// zero out the SOA fields that should not be required for
		// normal usage; they can be used as a covert channel as well=
		soa.Ns = "."
		soa.Mbox = "."
		soa.Serial = 0
		soa.Refresh = 0
		soa.Retry = 0
		soa.Expire = 0

		strippedNS = append(strippedNS, rr)
	}
	resp.Ns = slices.Clip(strippedNS)
}
