package egresseddie

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"code.dny.dev/ssrf"
	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/pkg/pool"
	"codeberg.org/miekg/dns/svcb"
	"github.com/google/nftables"
	"go.uber.org/zap"
	"golang.org/x/net/netutil"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"

	"github.com/capnspacehook/egress-eddie/assert"
	"github.com/capnspacehook/egress-eddie/resolve"
	"github.com/capnspacehook/egress-eddie/timedcache"
	"github.com/capnspacehook/egress-eddie/types"
)

const (
	listPortSetName = "ee-listen-ports"

	matchAllSubfilters = matchResult(math.MaxUint64)
)

var globalRequestID atomic.Uint64

type Filter struct {
	name                string
	maxInFlightRequests uint
	maxTCPConns         uint
	minTTLSecs          uint32
	maxTTLSecs          uint32
	action              disallowedAction

	subFilters []subFilter

	permissiveMode bool
	fullDNSLogging bool
	logger         *zap.Logger

	sem *semaphore.Weighted

	enforcer Enforcer

	udpSender   resolve.DNSSender
	tcpSender   resolve.DNSSender
	addrChecker *ssrf.Guardian

	udpSrv *dns.Server
	tcpSrv *dns.Server
}

type subFilter struct {
	opts *SubFilterOptions

	subEnforcer SubEnforcer

	// allowedTargets is a list of domains that were allowed by AllowedTargets
	// and should be allowed to be in request and response question names.
	allowedTargets *timedcache.TimedCache[string, struct{}]
}

type Enforcer interface {
	AddSubEnforcer(name string) (SubEnforcer, error)
	Begin() (EnforcerBatch, error)
}

type SubEnforcer interface {
	Name() string
	IPv4Set() *nftables.Set
	IPv6Set() *nftables.Set
}

type EnforcerBatch interface {
	Allow(se SubEnforcer, ipsToAllow map[netip.Addr]uint32) error
	Commit() error
}

func ListenAndFilter(ctx context.Context, logger *zap.Logger, config *Config, permissiveMode bool, fullDNSLogging bool) error {
	filters, err := CreateFilters(logger, config, permissiveMode, fullDNSLogging)
	if err != nil {
		return err
	}
	defer CloseFilters(filters)

	return startAll(ctx, logger, filters)
}

// CreateFilters initializes a UDP and TCP filter DNS server for every
// filter in config; none are started.
func CreateFilters(logger *zap.Logger, config *Config, permissiveMode, fullDNSLogging bool) ([]*Filter, error) {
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

	createEnforcer := config.enforcerCreator
	var table *nftables.Table
	if createEnforcer == nil {
		nft, err := nftables.New()
		if err != nil {
			return nil, fmt.Errorf("creating nftables connection: %w", err)
		}
		table, err = findOrCreateTable(nft, config.TableName)
		if err != nil {
			return nil, err
		}
		if err := createPortSet(config, nft, table); err != nil {
			return nil, err
		}

		createEnforcer = func(name string, logger *zap.Logger) Enforcer {
			return newNFTEnforcer(name, table, logger)
		}
	}

	filters := make([]*Filter, 0, len(config.Filters))
	for _, opts := range config.Filters {
		f, err := createFilter(logger, opts, createEnforcer, permissiveMode, fullDNSLogging, udpSender, tcpSender)
		if err != nil {
			CloseFilters(filters)
			return nil, err
		}
		filters = append(filters, f)
	}

	return filters, nil
}

func startAll(ctx context.Context, logger *zap.Logger, filters []*Filter) error {
	group, ctx := errgroup.WithContext(ctx)
	for _, f := range filters {
		udpLogger := f.logger.With(zap.String("proto", "udp"))
		group.Go(func() error {
			return serve(ctx, udpLogger, f.udpSrv)
		})
		tcpLogger := f.logger.With(zap.String("proto", "tcp"))
		group.Go(func() error {
			return serve(ctx, tcpLogger, f.tcpSrv)
		})
	}

	logger.Info("started filtering")

	return group.Wait()
}

// Name returns the name of the filter this server serves.
func (f *Filter) Name() string {
	return f.name
}

func (f *Filter) Handler() dns.Handler {
	return f
}

func CloseFilters(filters []*Filter) {
	for _, f := range filters {
		for _, sf := range f.subFilters {
			sf.close()
		}
	}
}

func createFilter(logger *zap.Logger, opts FilterOptions, createEnforcer EnforcerCreator, permissiveMode, fullDNSLogging bool, udpSender, tcpSender resolve.DNSSender) (*Filter, error) {
	filterLogger := logger.With(zap.String("filter.name", opts.Name))
	f := Filter{
		name:                opts.Name,
		maxInFlightRequests: *opts.MaxInFlightRequests,
		maxTCPConns:         *opts.MaxTCPConnections,
		minTTLSecs:          opts.minTTLSecs,
		maxTTLSecs:          opts.maxTTLSecs,
		action:              opts.action,
		permissiveMode:      permissiveMode,
		fullDNSLogging:      fullDNSLogging,
		logger:              filterLogger,
		enforcer:            createEnforcer(opts.Name, filterLogger),
		udpSender:           udpSender,
		tcpSender:           tcpSender,
	}
	if *opts.MaxInFlightRequests > 0 {
		f.sem = semaphore.NewWeighted(int64(*opts.MaxInFlightRequests))
	}

	var allowedIPv4Prefixes []netip.Prefix
	var allowedIPv6Prefixes []netip.Prefix
	for _, prefix := range opts.AllowedAnswerCIDRs {
		if prefix.Addr().Is4() {
			allowedIPv4Prefixes = append(allowedIPv4Prefixes, prefix)
		} else {
			allowedIPv6Prefixes = append(allowedIPv6Prefixes, prefix)
		}
	}

	var disallowedIPv4Prefixes []netip.Prefix
	var disallowedIPv6Prefixes []netip.Prefix
	for _, prefix := range opts.DisallowedAnswerCIDRs {
		if prefix.Addr().Is4() {
			disallowedIPv4Prefixes = append(disallowedIPv4Prefixes, prefix)
		} else {
			disallowedIPv6Prefixes = append(disallowedIPv6Prefixes, prefix)
		}
	}
	disallowedIPv4Prefixes = slices.Clip(disallowedIPv4Prefixes)
	disallowedIPv6Prefixes = slices.Clip(disallowedIPv6Prefixes)

	f.addrChecker = ssrf.New(
		ssrf.WithAllowedV4Prefixes(allowedIPv4Prefixes...),
		ssrf.WithAllowedV6Prefixes(allowedIPv6Prefixes...),
		ssrf.WithDeniedV4Prefixes(disallowedIPv4Prefixes...),
		ssrf.WithDeniedV6Prefixes(disallowedIPv6Prefixes...),
	)

	f.subFilters = make([]subFilter, len(opts.SubFilters))
	for i, sfOpt := range opts.SubFilters {
		sf, err := createSubFilter(filterLogger, &sfOpt, f.enforcer)
		if err != nil {
			return nil, err
		}
		f.subFilters[i] = sf
	}

	f.udpSrv = f.newServer(opts.ListenPort, "udp", 0)
	f.tcpSrv = f.newServer(opts.ListenPort, "tcp", *opts.MaxTCPConnections)

	return &f, nil
}

func createSubFilter(logger *zap.Logger, opts *SubFilterOptions, enforcer Enforcer) (subFilter, error) {
	subFilterLogger := logger.With(zap.String("sub.name", opts.Name))
	sf := subFilter{
		opts:           opts,
		allowedTargets: timedcache.New[string, struct{}](subFilterLogger),
	}

	se, err := enforcer.AddSubEnforcer(opts.Name)
	if err != nil {
		return subFilter{}, fmt.Errorf("adding sub enforcer %q: %w", opts.Name, err)
	}
	sf.subEnforcer = se

	return sf, nil
}

func (sf *subFilter) close() {
	sf.allowedTargets.Stop()
}

func (f *Filter) newServer(listenPort uint16, network string, maxTCPConns uint) *dns.Server {
	srv := dns.NewServer()
	srv.Addr = ":" + strconv.FormatUint(uint64(listenPort), 10)
	srv.Net = network
	srv.UDPSize = dns.DefaultMsgSize
	srv.MsgPool = pool.New(srv.UDPSize)

	// Limit the number of TCP connections if configured
	if network == "tcp" && maxTCPConns > 0 {
		srv.ListenFunc = func(s *dns.Server) {
			s.Listener = netutil.LimitListener(s.Listener, int(maxTCPConns))
		}
	}

	srv.MsgInvalidFunc = f.handleInvalidMsg
	srv.MsgAcceptFunc = f.handleMsgAccept
	srv.Handler = f

	return srv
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

func (f *Filter) handleInvalidMsg(req *dns.Msg, err error) {
	f.logger.Warn("invalid DNS message", zap.Error(err))
}

func (f *Filter) handleMsgAccept(m *dns.Msg) dns.MsgAcceptAction {
	return dns.MsgAccept
}

func (f *Filter) newErrorGate() *errorGate {
	return &errorGate{permissive: f.permissiveMode}
}

func (f *Filter) finalError(errGate *errorGate) *filterError {
	if f.permissiveMode && !errGate.empty() {
		return errGate.disallowedError()
	}
	return nil
}

func (f *Filter) ServeDNS(ctx context.Context, w dns.ResponseWriter, req *dns.Msg) {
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

func (f *Filter) handleRequest(ctx context.Context, logger *zap.Logger, w dns.ResponseWriter, req *dns.Msg) {
	logger.Info("received request", dnsFields(req, f.fullDNSLogging)...)

	isUDP := dnsutil.Network(w) == "udp"
	resp, filterErr := f.forwardRequest(ctx, logger, req, isUDP)
	if filterErr != nil {
		var rcode uint16

		err := filterErr.error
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
			isMalformed := errors.Is(filterErr, errMalformed)
			if resp == nil && f.action != drop && isMalformed {
				rcode = dns.RcodeFormatError
			} else if !f.permissiveMode {
				// requests are not disallowed in permissive mode so
				// no action will be taken
				switch f.action {
				case drop:
					return
				case refuseRcode:
					rcode = dns.RcodeRefused
				case nxdomainRcode:
					rcode = dns.RcodeNameError
				}
			}

			// let the client know if the upstream response was
			// malformed, the response will be non-nil if we're
			// in permissive mode
			if resp != nil && isMalformed && f.permissiveMode {
				rcode = dns.RcodeServerFailure
			}
		}

		// send the response we have through if we're in permissive mode,
		// but create a response if we don't have one
		if !f.permissiveMode || resp == nil || rcode == dns.RcodeServerFailure {
			resp = createResponse(req, rcode)

			// attempt to pack the response, remove all sections we haven't
			// already if we can't and send a SERVFAIL
			if err := resp.Pack(); err != nil {
				logger.Warn("failed to pack response, stripping sections and sending SERVFAIL", f.dropErrorFields(err, resp)...)

				resp.Question = resp.Question[:0]
				resp.Answer = resp.Answer[:0]
				resp.Ns = resp.Ns[:0]
				resp.Rcode = dns.RcodeServerFailure
				resp.Data = resp.Data[:0]
			}
		}
	}
	logger.Info("sending response", dnsFields(resp, f.fullDNSLogging)...)

	if _, err := io.Copy(w, resp); err != nil {
		logger.Warn("failed to send response", f.dropErrorFields(err, resp)...)
		return
	}

	logger.Debug("handled request")
}

func (f *Filter) forwardRequest(ctx context.Context, logger *zap.Logger, req *dns.Msg, isUDP bool) (resp *dns.Msg, retErr *filterError) {
	errGate := f.newErrorGate()

	if f.sem != nil {
		if !f.sem.TryAcquire(1) {
			return nil, errGate.serveFailError(types.ErrLimitReached)
		}
		defer f.sem.Release(1)
	}

	defer func() {
		if r := recover(); r != nil {
			// don't return panics as errors in tests
			if assert.Enabled {
				panic(r)
			}
			err := fmt.Errorf("panic: %v", r)
			retErr = errGate.serveFailError(err)
		}
	}()

	// skip unpacking again if the message was never unpacked originally,
	// this should only be possible in tests where handleRequest is called
	// with a request directly
	if len(req.Data) > 0 {
		// the server will stop unpacking at the question section but we
		// want to unpack everything to check it thoroughly
		req.Options = dns.MsgOptionUnpack
		if err := req.Unpack(); err != nil {
			errGate.add(fmt.Errorf("%w: unpacking request: %w", errMalformed, err))
			return nil, errGate.disallowedError()
		}
	}

	ri, reqRes, err := f.validateRequest(req)
	if err != nil && errGate.stop(err) {
		return nil, errGate.disallowedError()
	}

	var udpUpstream bool
	sender := f.tcpSender
	if isUDP {
		sender = f.udpSender
		udpUpstream = sender.TransportType() == "udp"
	}

	// randomize the ID and question name, this will help detect
	// blind spoofing attempts if we're forwarding over UDP
	randomizeRequest(&ri, req, udpUpstream)

	var reqRespReset bool
	defer func() {
		if !reqRespReset {
			restoreRequestResponse(ri, req, resp, udpUpstream)
		}
	}()

	if err := prepareForwardRequest(req, isUDP); err != nil {
		return nil, errGate.serveFailError(err)
	}

	logger.Debug("forwarding request", dnsFields(req, f.fullDNSLogging)...)
	resp, err = sender.SendRequest(ctx, req)
	if err != nil {
		return nil, errGate.serveFailError(err)
	}
	logger.Debug("received response", dnsFields(resp, f.fullDNSLogging)...)

	ipsToAllow, targetsToAllow, err := f.validateResponse(ri, resp, reqRes, udpUpstream)
	if err != nil && errGate.stop(err) {
		return resp, errGate.disallowedError()
	}

	// restore the request and response IDs and names so logs will be
	// accurate and callers can match the request to the response
	restoreRequestResponse(ri, req, resp, udpUpstream)
	reqRespReset = true

	if err := f.prepareResponse(ri, req, resp, isUDP); err != nil {
		return resp, errGate.serveFailError(err)
	}

	// don't handle answers if the response is not success
	if resp.Rcode != dns.RcodeSuccess {
		return resp, f.finalError(errGate)
	}

	if err := f.handleAnswers(ipsToAllow, targetsToAllow, reqRes); err != nil {
		return resp, errGate.serveFailError(err)
	}

	return resp, f.finalError(errGate)
}

type matchResult uint64

func (n *matchResult) set(i int) {
	*n |= 1 << uint(i)
}

func (n matchResult) get(i int) bool {
	return n&(1<<uint(i)) != 0
}

func (n matchResult) or(o matchResult) matchResult {
	return n | o
}

func (n matchResult) any() bool {
	return n != 0
}

type matchInfo struct {
	res matchResult
	ttl uint32
}

func addMatch[T comparable](logger *zap.Logger, a map[T]matchInfo, v T, mi matchInfo) {
	if prev, ok := a[v]; ok {
		mi.res = mi.res.or(prev.res)
	}
	a[v] = mi

	logger.Debug("added match", zap.Any("value", v), zap.Uint64("matchRes", uint64(mi.res)))
}

func (f *Filter) validateRequest(dnsMsg *dns.Msg) (types.RequestInfo, matchResult, error) {
	if len(dnsMsg.Question) == 0 {
		return types.RequestInfo{}, 0, fmt.Errorf("%w: no questions in request", errMalformed)
	} else if dnsMsg.Response || len(dnsMsg.Answer) > 0 || len(dnsMsg.Ns) > 0 {
		return types.RequestInfo{}, 0, fmt.Errorf("%w: response sent as request", errMalformed)
	}
	ri, err := types.NewRequestInfo(dnsMsg)
	if err != nil {
		return types.RequestInfo{}, 0, fmt.Errorf("%w: %w", errMalformed, err)
	}

	errGate := f.newErrorGate()
	// drop DNS requests with more than one question; this is
	// disallowed by RFC 9619: https://www.rfc-editor.org/info/rfc9619/#name-security-considerations
	if len(dnsMsg.Question) > 1 {
		if errGate.stop(fmt.Errorf("%d questions present in request, expected 1", len(dnsMsg.Question))) {
			return ri, 0, errGate
		}
	}
	if len(dnsMsg.Extra) > 0 {
		if errGate.stop(errors.New("additional records present in request")) {
			return ri, 0, errGate
		}
	}

	if dnsMsg.Authoritative || dnsMsg.Truncated || dnsMsg.RecursionAvailable || dnsMsg.Zero {
		if errGate.stop(errors.New("request contains flags only valid in a response")) {
			return ri, 0, errGate
		}
	}
	if dnsMsg.Rcode != 0 {
		if errGate.stop(fmt.Errorf("request contains rcode %s", rcodeToString(dnsMsg.Rcode))) {
			return ri, 0, errGate
		}
	}
	if ri.Opcode != dns.OpcodeQuery {
		if errGate.stop(fmt.Errorf("question opcode %s is not query", opcodeToString(ri.Opcode))) {
			return ri, 0, errGate
		}
	}
	if ri.Class != dns.ClassINET {
		if errGate.stop(fmt.Errorf("question class %s is not inet", classToString(ri.Class))) {
			return ri, 0, errGate
		}
	}

	// check the RR type first so that in enforcing mode if a request
	// has both a domain and RR type that are rejected the RR type is
	// reported as that will be more useful
	typeRes := f.rrTypeAllowed(ri.Type, matchAllSubfilters)
	if !typeRes.any() {
		if errGate.stop(fmt.Errorf("disallowed RR type %s for question", rrTypeToString(ri.Type))) {
			return ri, 0, errGate
		}
	}

	domainRes, err := f.domainAllowed(ri.Name, matchAllSubfilters)
	if err != nil {
		if errGate.stop(fmt.Errorf("validating domain name %q in question: %w", ri.Name, err)) {
			return ri, 0, errGate
		}
	}
	if !domainRes.any() && err == nil {
		if errGate.stop(fmt.Errorf("domain name %q in question is not allowed", ri.Name)) {
			return ri, 0, errGate
		}
	}

	// if no subfilters both allow the RR type and domain report the
	// RR type as the reason; also avoid reporting a rejected RR type
	// twice in permissive mode
	res := typeRes & domainRes
	if !res.any() && typeRes.any() && domainRes.any() {
		if errGate.stop(fmt.Errorf("disallowed RR type %s for question", rrTypeToString(ri.Type))) {
			return ri, 0, errGate
		}
	}

	return ri, res, errGate.result()
}

func randomizeRequest(ri *types.RequestInfo, req *dns.Msg, randomizeQCase bool) {
	ri.OriginalID = req.ID
	ri.ID = dns.ID()
	req.ID = ri.ID

	if !randomizeQCase {
		return
	}

	ri.OriginalName = req.Question[0].Header().Name
	ri.Name = dnsutil.Randomize(ri.Name)
	req.Question[0].Header().Name = ri.Name
}

func restoreRequestResponse(ri types.RequestInfo, req, resp *dns.Msg, randomizeQCase bool) {
	// restore the original ID and name so details in the logs are
	// accurate to the original request
	req.ID = ri.OriginalID
	req.RecursionDesired = ri.RecursionDesired
	if randomizeQCase {
		// the request should be validated already so this is safe
		req.Question[0].Header().Name = ri.OriginalName
	}

	if resp != nil {
		resp.Data = resp.Data[:0]
		// restore the ID and name originally in the request so clients
		// can match the request to the response correctly
		resp.ID = ri.OriginalID

		// we force this flag to be set on requests but set it to what the
		// client originally set on the response so it's what they expect
		resp.RecursionDesired = ri.RecursionDesired

		// the response may not be validated so check just in case
		if !randomizeQCase || len(resp.Question) == 0 || resp.Question[0].Header() == nil {
			return
		}
		resp.Question[0].Header().Name = ri.OriginalName
	}
}

func prepareForwardRequest(req *dns.Msg, udp bool) error {
	// set the DNSSEC flag to false so DNSSEC records won't be sent in
	// a response which we will reject
	req.Security = false
	req.AuthenticatedData = false
	req.CheckingDisabled = false

	// always set recursion desired; the upstream should be a recursive
	// resolver and it's one less bit for information to leak through
	req.RecursionDesired = true

	// EDNS is hop-by-hop, we don't want client's EDNS options passing
	// through to the server as they could be used to leak information
	// and they don't need to be passed through
	req.Pseudo = req.Pseudo[:0]
	req.CompactAnswers = false
	req.Delegation = false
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

func (f *Filter) validateResponse(reqInfo types.RequestInfo, resp *dns.Msg, reqRes matchResult, udpUpstream bool) (map[netip.Addr]matchInfo, map[string]matchInfo, error) {
	errGate := f.newErrorGate()

	// validate the response and compare it to the request
	if err := f.compareReqResp(reqInfo, resp, udpUpstream); err != nil {
		if errGate.stop(err) {
			return nil, nil, errGate
		}
	}

	// allow DNS response if there are no answers or the response code
	// isn't success; in this case the answers will be stripped so we
	// don't need to validate them
	if len(resp.Answer) == 0 || resp.Rcode != dns.RcodeSuccess {
		return nil, nil, errGate.result()
	}

	// validate all DNS answer owner names before adding any
	// IPs or domains any allowed lists
	ipsToAllow, targetsToAllow, err := f.validateAnswers(reqInfo, resp, reqRes)
	if err != nil {
		if errGate.stop(err) {
			return nil, nil, errGate
		}
	}

	return ipsToAllow, targetsToAllow, errGate.result()
}

func (f *Filter) compareReqResp(reqInfo types.RequestInfo, resp *dns.Msg, udpUpstream bool) error {
	if len(resp.Question) == 0 {
		return fmt.Errorf("%w: no questions in response", errMalformed)
	}
	// the message does not present as a response, if we send it to the
	// client they will likely reject it
	if !resp.Response {
		return fmt.Errorf("%w: request sent as response", errMalformed)
	}
	// upstream miekg/dns sometimes packs multiple questions incorrectly
	// and we want to reject this anyway to just return errMalformed to
	// avoid getting the response packed and sent back to the client
	if len(resp.Question) > 1 {
		// drop DNS responses with more than one question; this is
		// disallowed by RFC 9619: https://www.rfc-editor.org/info/rfc9619/#name-security-considerations
		return fmt.Errorf("%w: %d questions in response, expected 1", errMalformed, len(resp.Question))
	}

	if reqInfo.ID != resp.ID {
		return errors.New("request and response IDs do not match")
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

func (f *Filter) validateAnswers(ri types.RequestInfo, resp *dns.Msg, reqRes matchResult) (ipsToAllow map[netip.Addr]matchInfo, targetsToAllow map[string]matchInfo, _ error) {
	if assert.Enabled && !f.permissiveMode && !reqRes.any() {
		panic("request was rejected but response was validated in enforcing mode")
	}

	errGate := f.newErrorGate()
	ipsToAllow = make(map[netip.Addr]matchInfo)
	targetsToAllow = make(map[string]matchInfo)

	// in permissive mode responses are usually rejected due to their
	// requests being rejected first, logging both would be noise; only
	// log responses that no subfilter would allow on its own
	reqAllowed := !f.permissiveMode || reqRes.any()
	for _, a := range resp.Answer {
		h := a.Header()
		if h == nil {
			errGate.add(fmt.Errorf("%w: answer header is nil", errMalformed))
			return ipsToAllow, targetsToAllow, errGate
		}
		f.logger.Debug("handling answer", zap.String("name", h.Name))

		if h.Class != ri.Class {
			if errGate.stop(fmt.Errorf("answer RR class does not match request class: %s != %s", classToString(h.Class), classToString(ri.Class))) {
				return ipsToAllow, targetsToAllow, errGate
			}
		}

		ansRRType := dns.RRToType(a)
		if ansRRType != ri.Type && ansRRType != dns.TypeCNAME {
			if errGate.stop(fmt.Errorf("answer RR type does not match request type: %s != %s", rrTypeToString(ansRRType), rrTypeToString(ri.Type))) {
				return ipsToAllow, targetsToAllow, errGate
			}
		}

		ansRes := f.rrTypeAllowed(ansRRType, reqRes)
		if !ansRes.any() && (reqAllowed || !f.rrTypeAllowed(ansRRType, matchAllSubfilters).any()) {
			if errGate.stop(fmt.Errorf("disallowed RR type %s for answer", rrTypeToString(ansRRType))) {
				return ipsToAllow, targetsToAllow, errGate
			}
		}

		ownerName := PrepareDomainName(h.Name)
		ownerRes, err := f.domainAllowed(ownerName, ansRes)
		if err != nil {
			if errGate.stop(fmt.Errorf("validating owner domain name %q in answer of RR type %s: %w", h.Name, rrTypeToString(ansRRType), err)) {
				return ipsToAllow, targetsToAllow, errGate
			}
		}
		// if the owner name is a target from a previously allowed RR
		// it's safe to allow it
		if mi, ok := targetsToAllow[ownerName]; ok {
			ownerRes = ownerRes.or(mi.res & ansRes)
			f.logger.Debug("using match result for allowed target", zap.String("name", h.Name), zap.Uint64("matchRes", uint64(ownerRes)))
		}
		if !ownerRes.any() && err == nil && (reqAllowed || !f.nameAllowedByAny(ownerName)) {
			if errGate.stop(fmt.Errorf("owner domain name %q in answer of RR type %s is not allowed", h.Name, rrTypeToString(ansRRType))) {
				return ipsToAllow, targetsToAllow, errGate
			}
		}

		// ensure all target answers are allowed
		var emptyTarget bool
		var validateOnly bool
		var target string
		switch answer := a.(type) {
		case *dns.A:
			emptyTarget = true
			if !answer.Addr.IsValid() {
				errGate.add(fmt.Errorf("%w: IP address in A answer is invalid", errMalformed))
				return ipsToAllow, targetsToAllow, errGate
			}
			if !answer.Addr.Is4() {
				errGate.add(fmt.Errorf("%w: IP address %s in A answer is not an IPv4 address", errMalformed, answer.Addr))
				return ipsToAllow, targetsToAllow, errGate
			}
			if err := f.addrChecker.SafeAddr(answer.Addr); err != nil {
				if errGate.stop(fmt.Errorf("IP address in A answer: %w", err)) {
					return ipsToAllow, targetsToAllow, errGate
				}
			}
			addMatch(f.logger, ipsToAllow, answer.Addr, matchInfo{ownerRes, f.clampTTL(answer.Hdr.TTL)})
		case *dns.AAAA:
			emptyTarget = true
			if !answer.Addr.IsValid() {
				errGate.add(fmt.Errorf("%w: IP address in AAAA answer is invalid", errMalformed))
				return ipsToAllow, targetsToAllow, errGate
			}
			if !answer.Addr.Is6() {
				errGate.add(fmt.Errorf("%w: IP address %s in AAAA answer is not an IPv6 address", errMalformed, answer.Addr))
				return ipsToAllow, targetsToAllow, errGate
			}
			if answer.Addr.Is4In6() {
				if errGate.stop(fmt.Errorf("IP address %s in AAAA answer is an IPv4-mapped IPv6 address", answer.Addr)) {
					return ipsToAllow, targetsToAllow, errGate
				}
			}
			if err := f.addrChecker.SafeAddr(answer.Addr); err != nil {
				if errGate.stop(fmt.Errorf("IP address in AAAA answer: %w", err)) {
					return ipsToAllow, targetsToAllow, errGate
				}
			}
			addMatch(f.logger, ipsToAllow, answer.Addr, matchInfo{ownerRes, f.clampTTL(answer.Hdr.TTL)})
		case *dns.CNAME:
			target = answer.Target
		case *dns.SRV:
			target = answer.Target
		case *dns.HTTPS:
			stripSVCB(&answer.SVCB)
			target = answer.Target
		case *dns.SVCB:
			stripSVCB(answer)
			target = answer.Target
		case *dns.MX:
			target = answer.Mx
		case *dns.NS:
			target = answer.Ns
			// don't add nameservers as allowed targets to query
			validateOnly = true
		case *dns.SOA:
			if err := f.handleSOA(answer, ri.Name, false); err != nil {
				if errGate.stop(err) {
					return ipsToAllow, targetsToAllow, errGate
				}
			}
			emptyTarget = true
		default:
			// allowed RR type that we don't have any specific
			// checks for
			emptyTarget = true
		}

		// clamp the TTL first so all answers have a TTL in the
		// configured range
		ttl := f.clampTTL(h.TTL)
		h.TTL = ttl

		if emptyTarget || target == "." {
			continue
		}

		// restrict the subfilters that can match the target to what
		// matched the owner name
		targetRes, err := f.targetAllowed(target, ownerRes)
		if err != nil {
			if errGate.stop(fmt.Errorf("validating target domain name %q in answer of RR type %s: %w", target, rrTypeToString(ansRRType), err)) {
				return ipsToAllow, targetsToAllow, errGate
			}
		}
		if !targetRes.any() && err == nil && (reqAllowed || !f.nameAllowedByAny(target)) {
			if errGate.stop(fmt.Errorf("target domain name %q in answer is not allowed", target)) {
				return ipsToAllow, targetsToAllow, errGate
			}
		}
		if !validateOnly {
			addMatch(f.logger, targetsToAllow, PrepareDomainName(target), matchInfo{targetRes, ttl})
		}
	}

	return ipsToAllow, targetsToAllow, errGate.result()
}

func (f *Filter) nameAllowedByAny(name string) bool {
	res, err := f.domainNameAllowed(name, matchAllSubfilters, true)
	return err == nil && res.any()
}

func (f *Filter) rrTypeAllowed(rrType uint16, restrictRes matchResult) matchResult {
	var res matchResult
	for i, sf := range f.subFilters {
		if restrictRes.get(i) && slices.Contains(sf.opts.allowedRRTypes, rrType) {
			res.set(i)
		}
	}

	return res
}

// domainAllowed checks if a domain name from a question or an owner
// name from an answer is allowed by the filter.
func (f *Filter) domainAllowed(domain string, restrictRes matchResult) (matchResult, error) {
	return f.domainNameAllowed(domain, restrictRes, false)
}

// targetAllowed checks if a domain name from specific answer RRs that
// specify targets is allowed by the filter.
func (f *Filter) targetAllowed(target string, restrictRes matchResult) (matchResult, error) {
	// allow root labels, they're used in HTTPS and other RRs and are
	// harmless to allow
	if target == "." {
		return restrictRes, nil
	}

	return f.domainNameAllowed(target, restrictRes, true)
}

func (f *Filter) domainNameAllowed(domain string, restrictRes matchResult, isTarget bool) (matchResult, error) {
	lowerDomain := PrepareDomainName(domain)
	err := ValidDomainName(lowerDomain)
	if err != nil {
		return 0, err
	}

	f.logger.Debug("checking if domain is allowed", zap.String("domain", lowerDomain))

	res := f.matchName(lowerDomain, restrictRes, 0, false)
	// if the domain name is a target, check if it's allowed by any of
	// the allowed targets matchers or if already exists as an
	// additional allowed domain; we don't need to check if every
	// subfilter has matched against the domain name already
	if isTarget && restrictRes != res {
		// only check against subfilters who haven't matched the domain
		// already
		res = f.matchName(lowerDomain, restrictRes&^res, res, true)
	}

	return res, nil
}

func (f *Filter) matchName(name string, restrictRes, res matchResult, target bool) matchResult {
	for i, sf := range f.subFilters {
		if !restrictRes.get(i) {
			continue
		}

		if sf.opts.AllowAllDomains || (!target && sf.allowedTargets.Exists(name)) {
			res.set(i)
			continue
		}

		matchers := sf.opts.allowedDomainMatchers
		if target {
			matchers = sf.opts.allowedTargetMatchers
		}
		for _, matcher := range matchers {
			if matcher.Match(name) {
				res.set(i)
				break
			}
		}
	}

	return res
}

func (f *Filter) clampTTL(secs uint32) uint32 {
	return min(max(secs, f.minTTLSecs), f.maxTTLSecs)
}

// handleAnswers allows IPs and domains in answers of a DNS response;
// this should not be called until the DNS response is fully validated.
// TODO: add matched domains in comments
func (f *Filter) handleAnswers(ipsToAllow map[netip.Addr]matchInfo, targetsToAllow map[string]matchInfo, reqRes matchResult) error {
	if len(ipsToAllow) == 0 {
		f.addAllowedTargets(targetsToAllow)
		return nil
	}

	batch, err := f.enforcer.Begin()
	if err != nil {
		return err
	}

	for i, sf := range f.subFilters {
		// avoid allocating the map if the subfilter didn't match the
		// request question name; allow every IP in permissive mode
		if !f.permissiveMode && !reqRes.get(i) {
			continue
		}

		ips := make(map[netip.Addr]uint32)
		for ip, mi := range ipsToAllow {
			if !f.permissiveMode && !mi.res.get(i) {
				continue
			}
			ips[ip] = mi.ttl
		}
		if len(ips) == 0 {
			continue
		}

		if err := batch.Allow(sf.subEnforcer, ips); err != nil {
			return err
		}
	}
	if err := batch.Commit(); err != nil {
		return err
	}

	f.addAllowedTargets(targetsToAllow)

	return nil
}

func (f *Filter) addAllowedTargets(allowedTargets map[string]matchInfo) {
	for i, sf := range f.subFilters {
		for target, mi := range allowedTargets {
			// don't handle targets in permissive mode any differently,
			// IPs are always allowed because they affect traffic
			// enforcement but all domains are allowed in permissive
			/// mode anyway
			if !mi.res.get(i) {
				continue
			}

			sf.allowedTargets.Add(target, time.Duration(mi.ttl)*time.Second)
		}
	}
}

func (f *Filter) prepareResponse(reqInfo types.RequestInfo, req, resp *dns.Msg, isUDP bool) error {
	f.deepStripResponse(reqInfo, resp)

	// always set recursion available; the upstream should be a
	// recursive resolver
	resp.RecursionAvailable = true

	// pack the response so we can check early if is't malformed in a
	// non-obvious way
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
	} else if err := resp.Pack(); err != nil {
		return fmt.Errorf("packing response: %w", err)
	}

	return nil
}

func stripResponse(resp *dns.Msg) {
	// strip additional records, they aren't required and could be used
	// as a covert channel
	resp.Extra = resp.Extra[:0]
	resp.Pseudo = resp.Pseudo[:0]
	resp.Security = false
	resp.CompactAnswers = false
	resp.Delegation = false

	// we are a forwarding resolver so this should never be set
	resp.Authoritative = false
	// clear these flags we clear on requests as well to match
	resp.Zero = false
	resp.AuthenticatedData = false
	resp.CheckingDisabled = false
}

func (f *Filter) deepStripResponse(ri types.RequestInfo, resp *dns.Msg) {
	stripResponse(resp)

	if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 {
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
	// a successful response with no answers, or an unsuccessful
	// response; either way authority records are needed, but
	// should be stripped
	if len(resp.Ns) == 0 {
		return
	}

	qname := resp.Question[0].Header().Name
	strippedNS := make([]dns.RR, 0, len(resp.Ns))
	for _, rr := range resp.Ns {
		// skip any non-SOA records, SOA records that have a different
		// class than the request
		soa, ok := rr.(*dns.SOA)
		if !ok || soa.Hdr.Class != ri.Class {
			continue
		}
		// skip SOA records that aren't an ancestor of the request's
		// question name
		if err := f.handleSOA(soa, qname, true); err != nil {
			continue
		}

		strippedNS = append(strippedNS, soa)
	}
	resp.Ns = slices.Clip(strippedNS)
}

// handleSOA checks that the owner name is below the question name,
// clamps TTLs, and optionally strips other fields.
func (f *Filter) handleSOA(s *dns.SOA, qname string, strip bool) error {
	if !dnsutil.IsBelow(s.Hdr.Name, qname) {
		return fmt.Errorf("SOA owner name %q is not below %q question name", s.Hdr.Name, qname)
	}

	s.Hdr.TTL = f.clampTTL(s.Hdr.TTL)
	s.Minttl = f.clampTTL(s.Minttl)

	if !strip {
		// a mname of '.' is legal and should be allowed
		if s.Ns != "." {
			if err := ValidDomainName(s.Ns); err != nil {
				return fmt.Errorf("validating SOA MNAME domain name %q: %w", s.Ns, err)
			}
		}
		return nil
	}

	// zero out the SOA fields that should not be required for
	// normal usage; they can be used as a covert channel as well
	s.Ns = "."
	s.Mbox = "."
	s.Serial = 0
	s.Refresh = 0
	s.Retry = 0
	s.Expire = 0

	return nil
}

// stripSVCB removes all IP hints from a SVCB record. We don't validate
// or allow IP hints so it can only be a source of confusion for clients.
func stripSVCB(s *dns.SVCB) {
	pairs := make([]svcb.Pair, 0, len(s.Value))
	for _, pair := range s.Value {
		switch svcb.PairToKey(pair) {
		case svcb.KeyIPv4Hint:
		case svcb.KeyIPv6Hint:
		default:
			pairs = append(pairs, pair)
		}
	}

	s.Value = pairs
}
