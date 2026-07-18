package egresseddie

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"code.dny.dev/ssrf"
	"codeberg.org/miekg/dns"
	"github.com/florianl/go-nfqueue/v2"
	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/capnspacehook/egress-eddie/packet"
	"github.com/capnspacehook/egress-eddie/resolve"
	"github.com/capnspacehook/egress-eddie/timedcache"
	"github.com/capnspacehook/egress-eddie/types"
)

const (
	// from github.com/torvalds/linux/tree/master/include/uapi/linux/netfilter/nf_conntrack_common.h
	stateEstablished = iota
	stateRelated
	stateNew
	stateIsReply
	stateEstablishedReply = stateEstablished + stateIsReply
	stateRelatedReply     = stateRelated + stateIsReply
	stateUntracked        = 7

	// TODO: make configurable?
	numBufferedDoHRequests = 1024
	numDoHWorkers          = 4
	dohSendTimeout         = time.Second

	componentKey = "component"
)

// this must be kept up to date with the type switches in
// validateDNSAnswers and handleAnswers
var allowedRRTypes = []uint16{
	dns.TypeA,
	dns.TypeAAAA,
	dns.TypeCNAME,
	dns.TypeSRV,
	dns.TypeHTTPS,
	dns.TypeSVCB,
	dns.TypeMX,
}

type FilterManager struct {
	signaler *signaler

	started bool

	permissiveMode bool
	fullDNSLogging bool
	logger         *zap.Logger

	injector resolve.DNSInjector

	dnsRespNF enforcer

	filters []*filter
}

type filter struct {
	dnsReqSignaler *signaler

	started bool
	wg      sync.WaitGroup

	opts *FilterOptions

	permissiveMode bool
	fullDNSLogging bool
	logger         *zap.Logger

	dnsReqNF enforcer

	addrChecker *ssrf.Guardian

	sender     resolve.DNSSender
	dohQueries chan dohRequest
	injector   resolve.DNSInjector

	connections    *pendingRequests
	allowedIPs     *timedcache.TimedCache[netip.Addr, struct{}]
	allowedTargets *timedcache.TimedCache[string, struct{}]
}

type signaler struct {
	readyCh chan struct{}
	abortCh chan struct{}
}

func newSignaler() *signaler {
	return &signaler{
		readyCh: make(chan struct{}),
		abortCh: make(chan struct{}),
	}
}

func (s *signaler) ready() {
	close(s.readyCh)
}

func (s *signaler) isReady() <-chan struct{} {
	return s.readyCh
}

func (s *signaler) abort() {
	close(s.abortCh)
}

func (s *signaler) shouldAbort() <-chan struct{} {
	return s.abortCh
}

type dohRequest struct {
	reqMsg *dns.Msg
	ri     types.RequestInfo
	connID types.ConnectionID
	attr   nfqueue.Attribute
}

// enforcer sets verdicts on packets.
type enforcer interface {
	SetVerdict(id uint32, verdict int) error
	Close() error
}

type verdict int

const (
	dropVerdict   verdict = nfqueue.NfDrop
	acceptVerdict verdict = nfqueue.NfAccept
	// ignoreVerdict is not a nfqueue verdict type, it signals that the
	// verdict can't be set and the packet should be ignored
	ignoreVerdict verdict = 10
)

// packetCallback is a function that decides whether to allow or drop packets.
type packetCallback func(attr nfqueue.Attribute) verdict

// hookCreator is a function that creates a hook function for a given queue.
type hookCreator func(queueNum uint16, e enforcer) nfqueue.HookFunc

type enforcerCreator func(ctx context.Context, logger *zap.Logger, queueNum uint16, createHook hookCreator) (enforcer, error)

// CreateFilters creates packet filters. The returned FilterManager can
// be used to start or stop packet filtering.
func CreateFilters(ctx context.Context, logger *zap.Logger, config *Config, permissiveMode bool, fullDNSLogging bool) (*FilterManager, error) {
	f := FilterManager{
		signaler:       newSignaler(),
		permissiveMode: permissiveMode,
		fullDNSLogging: fullDNSLogging,
		logger:         logger,
		filters:        make([]*filter, len(config.Filters)),
	}

	// if mock enforcers and senders are not set, use real ones
	newEnforcer := config.enforcerCreator
	if newEnforcer == nil {
		newEnforcer = openNfQueue
	}

	dnsSender := config.sender
	f.injector = config.injector
	if config.ResolveWithDoH {
		if dnsSender == nil {
			var err error
			dnsSender, err = resolve.NewDoHSender(config.DoHURL, config.DoHServerName)
			if err != nil {
				return nil, err
			}
		}

		// if any filter will need to process incoming DNS traffic and
		// DoH resolution is enabled, the injector must be used
		anyAllowedDomains := slices.ContainsFunc(config.Filters, func(opt FilterOptions) bool {
			return opt.AllowAllDomains || len(opt.AllowedDomains) > 0
		})
		if anyAllowedDomains && f.injector == nil {
			var err error
			f.injector, err = resolve.NewDNSInjector()
			if err != nil {
				return nil, err
			}
		}
	}

	nf, err := newEnforcer(ctx, logger, config.DNSResponseQueue, newDNSResponseCallback(&f))
	if err != nil {
		return nil, err
	}
	f.dnsRespNF = nf

	for i, opts := range config.Filters {
		filter, err := createFilter(ctx, logger, &opts, false, f.permissiveMode, f.fullDNSLogging, newEnforcer, dnsSender, f.injector)
		if err != nil {
			// TODO: stop other filters here
			return nil, err
		}

		f.filters[i] = filter
	}

	return &f, nil
}

// Start starts packet filtering.
func (f *FilterManager) Start() {
	// Let the DNS response callback know everything is setup. The
	// callback will be executing on another goroutine started by
	// nfqueue.RegisterWithErrorFunc, but only after a packet is
	// received on its nfqueue.
	f.signaler.ready()

	for i := range f.filters {
		f.filters[i].start()
	}

	f.started = true
}

// Stop stops packet filtering and cleans up owned resources.
func (f *FilterManager) Stop() {
	// if the filters have not been started yet, tell running goroutines
	// to abort and finish
	if !f.started {
		f.signaler.abort()
	}

	if f.dnsRespNF != nil {
		f.dnsRespNF.Close()
	}

	for i := range f.filters {
		f.filters[i].close()
	}

	if f.injector != nil {
		if err := f.injector.Close(); err != nil {
			f.logger.Error("closing raw socket", zap.Error(err))
		}
	}
}

func createFilter(ctx context.Context, logger *zap.Logger, opts *FilterOptions, isSelfFilter, permissiveMode, fullDNSLogging bool, newEnforcer enforcerCreator, sender resolve.DNSSender, injector resolve.DNSInjector) (*filter, error) {
	filterLogger := logger
	if opts.Name != "" {
		filterLogger = filterLogger.With(zap.String("filter.name", opts.Name))
	}

	f := filter{
		dnsReqSignaler: newSignaler(),
		opts:           opts,
		permissiveMode: permissiveMode,
		fullDNSLogging: fullDNSLogging,
		logger:         filterLogger,
		sender:         sender,
		injector:       injector,
		allowedIPs:     timedcache.New[netip.Addr, struct{}](filterLogger),
		allowedTargets: timedcache.New[string, struct{}](filterLogger),
		connections:    newPendingRequests(filterLogger, resolve.DNSQueryTimeout),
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

	if f.injector != nil {
		f.dohQueries = make(chan dohRequest, numBufferedDoHRequests)
		f.startDoHRequestHandlers(ctx, filterLogger, numDoHWorkers)
	}

	if opts.DNSQueue != 0 {
		nf, err := newEnforcer(ctx, filterLogger, opts.DNSQueue, newDNSRequestCallback(&f))
		if err != nil {
			return nil, fmt.Errorf("starting DNS nfqueues: %w", err)
		}
		f.dnsReqNF = nf
	}

	return &f, nil
}

func openNfQueue(ctx context.Context, logger *zap.Logger, queueNum uint16, createHook hookCreator) (enforcer, error) {
	nfqConf := nfqueue.Config{
		NfQueue:      queueNum,
		MaxPacketLen: 0xffff,
		MaxQueueLen:  0xffff,
		AfFamily:     unix.AF_UNSPEC,
		Copymode:     nfqueue.NfQnlCopyPacket,
		Flags:        nfqueue.NfQaCfgFlagConntrack,
	}

	nf, err := nfqueue.Open(&nfqConf)
	if err != nil {
		return nil, fmt.Errorf("opening nfqueue: %w", err)
	}

	// close the nfqueue connection in case of an error
	var ok bool
	defer func() {
		if !ok {
			nf.Close()
		}
	}()

	// Set options to the nfqueue's netlink socket if possible to enable
	// better error messages and more strict checking of arguments from
	// the kernel. Ignore ENOPROTOOPT errors, that just means the kernel
	// doesn't support that option.
	err = nf.Con.SetOption(netlink.ExtendedAcknowledge, true)
	if err != nil && !errors.Is(err, unix.ENOPROTOOPT) {
		return nil, fmt.Errorf("setting ExtendedAcknowledge netlink option: %w", err)
	}
	err = nf.Con.SetOption(netlink.GetStrictCheck, true)
	if err != nil && !errors.Is(err, unix.ENOPROTOOPT) {
		return nil, fmt.Errorf("setting GetStrictCheck netlink option: %w", err)
	}

	hook := createHook(queueNum, nf)
	if err := nf.RegisterWithErrorFunc(ctx, hook, newErrorCallback(logger)); err != nil {
		return nil, fmt.Errorf("registering nfqueue: %w", err)
	}

	ok = true

	return nf, nil
}

func (f *filter) start() {
	if f.opts.DNSQueue != 0 {
		f.dnsReqSignaler.ready()
	}

	f.started = true
}

func (f *filter) close() {
	// if the filter has not been started yet, tell running goroutines
	// to abort and finish
	if !f.started {
		if f.opts.DNSQueue != 0 {
			f.dnsReqSignaler.abort()
		}
	}

	if f.dohQueries != nil {
		close(f.dohQueries)
	}
	f.wg.Wait()

	if f.dnsReqNF != nil {
		f.dnsReqNF.Close()
	}

	f.connections.Stop()
	if f.allowedIPs != nil {
		f.allowedIPs.Stop()
	}
	if f.allowedTargets != nil {
		f.allowedTargets.Stop()
	}
}

func (f *filter) startDoHRequestHandlers(ctx context.Context, logger *zap.Logger, numWorkers int) {
	logger = logger.With(zap.String(componentKey, "doh-proxy"))
	sender := resolve.NewSingleFlightSender(f.sender)

	for range numWorkers {
		f.wg.Go(func() {
			for r := range f.dohQueries {
				logger.Info("forwarding DNS request over DoH", dnsFields(r.reqMsg, f.fullDNSLogging)...)
				respMsg, err := sender.SendRequest(ctx, r.reqMsg)
				if err != nil {
					logger.Error("forwarding DoH request", zap.Error(err))
					continue
				}

				ipv4ToAllow, ipv6ToAllow, err := f.validateDNSResponse(r.ri, respMsg, true)
				if err != nil {
					logger.Warn("dropping DNS response", f.dropReasonFields(err, respMsg)...)
					continue
				}
				if err := f.handleAnswers(respMsg, ipv4ToAllow, ipv6ToAllow); err != nil {
					logger.Warn("dropping DNS response", f.dropReasonFields(err, respMsg)...)
					continue
				}

				logger.Info("injecting DNS response from DoH", dnsFields(respMsg, f.fullDNSLogging)...)
				if err := f.injector.InjectResponse(respMsg, r.connID, r.attr); err != nil {
					logger.Error("injecting DNS response", zap.Error(err))
					continue
				}
			}
		})
	}
}

func newDNSRequestCallback(f *filter) hookCreator {
	decoder := packet.NewDNSDecoder()
	var dohSendTimer *time.Timer
	if f.dohQueries != nil {
		dohSendTimer = time.NewTimer(dohSendTimeout)
	}

	createCallback := func(logger *zap.Logger) packetCallback {
		return func(attr nfqueue.Attribute) verdict {
			// wait until the filter manager is setup to prevent race conditions
			select {
			case <-f.dnsReqSignaler.isReady():
			case <-f.dnsReqSignaler.shouldAbort():
				// the filter manager has been stopped before it was started,
				// return so the parent filter can finish cleaning up
				return ignoreVerdict
			}

			if attr.PacketID == nil {
				logger.Warn("ignoring packet with no packet ID")
				return ignoreVerdict
			}
			if attr.CtInfo == nil {
				logger.Warn("dropping packet with no connection state")
				return dropVerdict
			}
			if attr.HwProtocol == nil {
				logger.Warn("dropping packet with no hardware protocol")
				return dropVerdict
			}
			if attr.Payload == nil {
				logger.Warn("dropping packet with no payload")
				return dropVerdict
			}

			// verify DNS request is from a new or established connection
			if *attr.CtInfo != stateNew && !connIsEstablished(*attr.CtInfo) {
				logger.Warn("dropping DNS request with unknown state", zap.Uint32("conn.state", *attr.CtInfo))
				return dropVerdict
			}
			if *attr.HwProtocol != unix.ETH_P_IP && *attr.HwProtocol != unix.ETH_P_IPV6 {
				logger.Warn("dropping packet with unknown hardware protocol", zap.Uint16("hw.protocol", *attr.HwProtocol))
				return dropVerdict
			}

			reqMsg, connID, err := decoder.DecodeDNSPacket(*attr.Payload, *attr.HwProtocol == unix.ETH_P_IPV6, false)
			if err != nil {
				fields := []zap.Field{zap.Error(err)}
				if reqMsg != nil {
					fields = append(fields, dnsFields(reqMsg, f.fullDNSLogging)...)
				}
				logger.Error("parsing DNS packet", fields...)
				return dropVerdict
			}
			logger := logger.With(zap.Stringer("conn.src", connID.Src), zap.Stringer("conn.dst", connID.Dst))

			// validate DNS request questions are for allowed
			// domains, drop them otherwise
			ri, err := f.validateDNSRequest(reqMsg)
			if err != nil {
				logger.Warn("dropping DNS request", f.dropReasonFields(err, reqMsg)...)
				return dropVerdict
			}

			// proxy requests over DoH if we're configured to
			if f.dohQueries != nil {
				req := dohRequest{
					reqMsg: reqMsg,
					ri:     ri,
					connID: connID,
					attr:   attr,
				}

				dohSendTimer.Reset(dohSendTimeout)
				select {
				case f.dohQueries <- req:
				case <-dohSendTimer.C:
					err := errors.New("DoH request send timeout; internal queue is full")
					logger.Warn("dropping DNS request", f.dropReasonFields(err, reqMsg)...)
					return dropVerdict
				}

				// If we are proxying the response over DoH, always drop
				// the original request. The sender won't know we dropped
				// it as UDP is stateless, and we already got a response
				// using DoH so this plaintext request doesn't need to
				// reach the resolver.
				return dropVerdict
			}

			logger.Debug("adding connection")
			if !f.connections.Add(connID, ri) {
				err := errors.New("too many pending requests on this connection")
				logger.Warn("dropping DNS request", f.dropReasonFields(err, reqMsg)...)
				return dropVerdict
			}

			logger.Info("allowing DNS request", dnsFields(reqMsg, f.fullDNSLogging)...)

			return acceptVerdict
		}
	}

	return func(queueNum uint16, e enforcer) nfqueue.HookFunc {
		logger := f.logger.With(
			zap.String(componentKey, "filter"),
			zap.String("filter.type", "dns-req"),
			zap.Uint16("queue.num", queueNum),
		)
		if f.permissiveMode {
			logger = logger.With(zap.Bool("permissive", true))
		}
		logger.Info("started nfqueue")

		return newHookFunc(logger, e, createCallback(logger), f.permissiveMode)
	}
}

func (f *filter) validateDNSRequest(dnsMsg *dns.Msg) (types.RequestInfo, error) {
	if dnsMsg.Response || len(dnsMsg.Answer) > 0 || len(dnsMsg.Ns) > 0 {
		return types.RequestInfo{}, errors.New("DNS response sent as request")
	}

	ri, err := types.NewRequestInfo(dnsMsg)
	if err != nil {
		return types.RequestInfo{}, err
	}

	if ri.Opcode != dns.OpcodeQuery {
		return types.RequestInfo{}, fmt.Errorf("question opcode %s is not QUERY", opcodeToString(dnsMsg.Opcode))
	}
	if ri.Class != dns.ClassINET {
		return types.RequestInfo{}, fmt.Errorf("question class %s is not INET", classToString(ri.Class))
	}
	if !slices.Contains(allowedRRTypes, ri.Type) {
		return types.RequestInfo{}, fmt.Errorf("question type %s is not allowed", rrTypeToString(ri.Type))
	}

	ok, err := f.validateDNSName(ri.Type, ri.Name)
	if err != nil {
		return types.RequestInfo{}, fmt.Errorf("validating domain name %q in question: %w", ri.Name, err)
	}
	if !ok {
		return types.RequestInfo{}, fmt.Errorf("domain name %q in question is not allowed", ri.Name)
	}

	return ri, nil
}

func (f *filter) validateDNSResponse(ri types.RequestInfo, respMsg *dns.Msg, requireReqRespCompare bool) (uint, uint, error) {
	if requireReqRespCompare {
		// confirm that the request and response ID and question matches
		if err := f.compareDNSReqResp(ri, respMsg); err != nil {
			return 0, 0, err
		}
	}

	// allow DNS response if there are no answers
	if len(respMsg.Answer) == 0 {
		return 0, 0, nil
	}

	// validate all DNS answer owner names before adding any
	// IPs or domains any allowed lists
	ipv4ToAllow, ipv6ToAllow, err := f.validateDNSAnswers(respMsg)
	if err != nil {
		return 0, 0, err
	}

	return ipv4ToAllow, ipv6ToAllow, nil
}

func (f *filter) compareDNSReqResp(req types.RequestInfo, resp *dns.Msg) error {
	if req.ID != resp.ID {
		return errors.New("request and response IDs do not match")
	}
	if len(resp.Question) == 0 {
		return errors.New("no questions in DNS response")
	}
	if len(resp.Question) > 1 {
		// drop DNS responses with more than one question; this is
		// disallowed by RFC 9619: https://www.rfc-editor.org/info/rfc9619/#name-security-considerations
		return fmt.Errorf("%d questions in DNS response, expected 1", len(resp.Question))
	}

	// the response question should match the request's question
	respQ := resp.Question[0]
	respQHdr := respQ.Header()
	if respQHdr == nil {
		return errors.New("response question header is nil")
	}
	qType := dns.RRToType(respQ)

	if req.Type != qType {
		return errors.New("request and response question types do not match")
	} else if req.Opcode != resp.Opcode {
		return errors.New("request and response question opcodes do not match")
	} else if req.Class != respQHdr.Class {
		return errors.New("request and response question classes do not match")
	} else if req.Name != strings.ToLower(respQHdr.Name) {
		return errors.New("request and response question names do not match")
	}

	return nil
}

func (f *filter) validateDNSAnswers(dnsMsg *dns.Msg) (uint, uint, error) {
	var ipv4ToAllow uint
	var ipv6ToAllow uint
	var allowedTargets []string

	for _, a := range dnsMsg.Answer {
		h := a.Header()
		if h == nil {
			return 0, 0, errors.New("answer header is nil")
		}

		if h.Class != dns.ClassINET {
			return 0, 0, fmt.Errorf("answer RR class %s is not INET", classToString(h.Class))
		}

		rrType := dns.RRToType(a)
		if !slices.Contains(allowedRRTypes, rrType) {
			return 0, 0, fmt.Errorf("disallowed RR type %s for answer", rrTypeToString(rrType))
		}

		// if the owner name is a target from a previous allowed RR it's
		// safe to allow it
		if !slices.Contains(allowedTargets, prepareDomainName(h.Name)) {
			ok, err := f.validateDNSName(rrType, h.Name)
			if err != nil {
				return 0, 0, fmt.Errorf("validating owner domain name %q in answer of RR type %s: %w", h.Name, rrTypeToString(rrType), err)
			}
			if !ok {
				return 0, 0, fmt.Errorf("owner domain name %q in answer of RR type %s is not allowed", h.Name, rrTypeToString(rrType))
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
				return 0, 0, fmt.Errorf("IP address %s in A answer is not an IPv4 address", answer.Addr)
			}
			if err := f.addrChecker.SafeAddr(answer.Addr); err != nil {
				return 0, 0, fmt.Errorf("IP address in A answer: %w", err)
			}
			ipv4ToAllow++
		case *dns.AAAA:
			emptyTarget = true
			if !answer.Addr.Is6() {
				return 0, 0, fmt.Errorf("IP address %s in AAAA answer is not an IPv6 address", answer.Addr)
			}
			if answer.Addr.Is4In6() {
				return 0, 0, fmt.Errorf("IP address %s in AAAA answer is an IPv4-mapped IPv6 address", answer.Addr)
			}
			if err := f.addrChecker.SafeAddr(answer.Addr); err != nil {
				return 0, 0, fmt.Errorf("IP address in AAAA answer: %w", err)
			}
			ipv6ToAllow++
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
		if emptyTarget || target == "." {
			continue
		}

		ok, err := f.targetAllowed(target)
		if err != nil {
			return 0, 0, fmt.Errorf("validating target %q in answer of RR type %s: %w", target, rrTypeToString(rrType), err)
		}
		if !ok {
			return 0, 0, fmt.Errorf("target domain name %q in answer is not allowed", target)
		}
		allowedTargets = append(allowedTargets, prepareDomainName(target))
	}

	return ipv4ToAllow, ipv6ToAllow, nil
}

func (f *filter) validateDNSName(qtype uint16, name string) (bool, error) {
	// strip prefix labels from appropriate question types, ex a domain
	// for a SRV record might begin with '_https._tcp'
	var strippedName string
	switch qtype {
	case dns.TypeSRV:
		s, labelsStripped := stripPrefixLabels(name)
		if labelsStripped < 2 {
			return false, errors.New("not enough prefix labels")
		} else if labelsStripped > 2 {
			return false, errors.New("too many prefix labels")
		}
		strippedName = s
	case dns.TypeHTTPS:
		s, labelsStripped := stripPrefixLabels(name)
		if labelsStripped != 0 && labelsStripped != 2 {
			return false, errors.New("unexpected number of prefix labels")
		}
		strippedName = s
	case dns.TypeSVCB:
		s, labelsStripped := stripPrefixLabels(name)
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
	err := validDomainName(domain)
	if err != nil {
		return false, err
	}

	// if all domains are allowed we don't need to check anything else
	if f.opts.AllowAllDomains {
		return true, nil
	}

	lowerDomain := prepareDomainName(domain)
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

// handleAnswers allows IPs and domains in answers of a DNS response;
// this should not be called until the DNS response is fully validated.
func (f *filter) handleAnswers(dnsMsg *dns.Msg, ipv4ToAllow, ipv6ToAllow uint) error {
	nft, err := nftables.New(nftables.AsLasting())
	if err != nil {
		return fmt.Errorf("creating nftables connection: %w", err)
	}

	ttl := f.opts.AllowAnswersFor
	ipv4Elems := make([]nftables.SetElement, 0, ipv4ToAllow)
	ipv6Elems := make([]nftables.SetElement, 0, ipv6ToAllow)

	for _, a := range dnsMsg.Answer {
		var target string
		// types here must match allowedRRTypes slice
		switch answer := a.(type) {
		case *dns.A:
			ipv4Elems = append(ipv4Elems, nftables.SetElement{
				Key:     answer.Addr.AsSlice(),
				Timeout: ttl,
			})
		case *dns.AAAA:
			ipv6Elems = append(ipv6Elems, nftables.SetElement{
				Key:     answer.Addr.AsSlice(),
				Timeout: ttl,
			})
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
			// allowed RR type that we don't process
		}
		// temporarily allow resolution of the target domain, but skip root domains
		if target != "" && target != "." {
			f.allowedTargets.Add(prepareDomainName(target), ttl)
		}
	}

	table := nftables.Table{
		Name:   "egress-eddie",
		Family: nftables.TableFamilyINet,
	}

	set4 := nftables.Set{
		Table:      &table,
		Name:       "v4",
		HasTimeout: true,
	}
	if err := nft.SetAddElements(&set4, ipv4Elems); err != nil {
		return fmt.Errorf("creating IPv4 elements: %w", err)
	}

	set6 := nftables.Set{
		Table:      &table,
		Name:       "v6",
		HasTimeout: true,
	}
	if err := nft.SetAddElements(&set6, ipv6Elems); err != nil {
		return fmt.Errorf("creating IPv6 elements: %w", err)
	}

	if err := nft.Flush(); err != nil {
		return fmt.Errorf("setting nftables set elements: %w", err)
	}

	return nil
}

func newHookFunc(logger *zap.Logger, e enforcer, callback packetCallback, permissiveMode bool) nfqueue.HookFunc {
	return func(attr nfqueue.Attribute) int {
		// panics should be very rare, but worth recovering from them as
		// defense in depth
		defer func() {
			if r := recover(); r != nil {
				logger.Error("recovered from panic", zap.Any("panic", r))
				// attempt to set a drop verdict to fail closed; we don't
				// know what caused the panic so this may panic as well, but
				// chances are high that the panic happened in the callback,
				// not when setting a verdict, and we don't want the nfqueue
				// to fill up
				setVerdict(logger, e, attr, dropVerdict, permissiveMode)
			}
		}()

		v := callback(attr)
		setVerdict(logger, e, attr, v, permissiveMode)
		return 0
	}
}

func newDNSResponseCallback(f *FilterManager) hookCreator {
	decoder := packet.NewDNSDecoder()

	createCallback := func(logger *zap.Logger) packetCallback {
		return func(attr nfqueue.Attribute) verdict {
			// wait until the filter manager is setup to prevent race conditions
			select {
			case <-f.signaler.isReady():
			case <-f.signaler.shouldAbort():
				// the filter manager has been stopped before it was started,
				// return so the parent filter can finish cleaning up
				return ignoreVerdict
			}

			if attr.PacketID == nil {
				logger.Warn("dropping packet with no packet ID")
				return ignoreVerdict
			}
			if attr.CtInfo == nil {
				logger.Warn("dropping packet with no connection state")
				return dropVerdict
			}
			if attr.HwProtocol == nil {
				logger.Warn("dropping packet with no hardware protocol")
				return dropVerdict
			}
			if attr.Payload == nil {
				logger.Warn("dropping packet with no payload")
				return dropVerdict
			}

			// since DNS requests are filtered above, we only process
			// DNS responses of established packets to make sure a
			// local attacker can't connect to disallowed IPs by
			// sending a DNS response with an attacker specified IP
			// as an answer, thereby allowing that IP
			if !connIsEstablished(*attr.CtInfo) {
				logger.Warn("dropping DNS response with that is not from an established connection", zap.Uint32("conn.state", *attr.CtInfo))
				return dropVerdict
			}
			if *attr.HwProtocol != unix.ETH_P_IP && *attr.HwProtocol != unix.ETH_P_IPV6 {
				logger.Warn("dropping packet with unknown hardware protocol", zap.Uint16("hw.protocol", *attr.HwProtocol))
				return dropVerdict
			}

			respMsg, connID, err := decoder.DecodeDNSPacket(*attr.Payload, *attr.HwProtocol == unix.ETH_P_IPV6, true)
			if err != nil {
				logger.Warn("parsing DNS packet", zap.Error(err))
				return dropVerdict
			}
			logger := logger.With(zap.Stringer("conn.src", connID.Src), zap.Stringer("conn.dst", connID.Dst))

			connFilter, reqInfo, err := f.findConnFilter(respMsg, connID)
			if err != nil {
				logger.Info("dropping DNS response", f.dropReasonFields(err, respMsg)...)
				return dropVerdict
			}
			logger = logger.With(zap.String("dns-req.filter.name", connFilter.opts.Name))

			// if we are proxying requests over DoH, we should never
			// receive plaintext DNS responses
			if connFilter.dohQueries != nil {
				err := errors.New("unsolicited UDP DNS response")
				logger.Warn("dropping DNS response", f.dropReasonFields(err, respMsg)...)
				return dropVerdict
			}

			// the response question has already been matched against
			// the request's question in findConnFilter so we don't
			// need to do it again
			ipv4ToAllow, ipv6ToAllow, err := connFilter.validateDNSResponse(reqInfo, respMsg, false)
			if err != nil {
				logger.Info("dropping DNS response", connFilter.dropReasonFields(err, respMsg)...)
				return dropVerdict
			}
			if err := connFilter.handleAnswers(respMsg, ipv4ToAllow, ipv6ToAllow); err != nil {
				logger.Info("dropping DNS response", connFilter.dropReasonFields(err, respMsg)...)
				return dropVerdict
			}

			logger.Info("allowing DNS response", dnsFields(respMsg, f.fullDNSLogging)...)

			return acceptVerdict
		}
	}

	return func(queueNum uint16, e enforcer) nfqueue.HookFunc {
		logger := f.logger.With(
			zap.String(componentKey, "filter"),
			zap.String("filter.type", "dns-resp"),
			zap.Uint16("queue.num", queueNum),
		)
		if f.permissiveMode {
			logger = logger.With(zap.Bool("permissive", true))
		}
		logger.Info("started nfqueue")

		return newHookFunc(logger, e, createCallback(logger), f.permissiveMode)
	}
}

// findConnFilter attempts to find the filter and request info for a
// given response on a given connection.
func (f *FilterManager) findConnFilter(respMsg *dns.Msg, connID types.ConnectionID) (connFilter *filter, reqInfo types.RequestInfo, err error) {
	respInfo, err := types.NewRequestInfo(respMsg)
	if err != nil {
		return nil, types.RequestInfo{}, err
	}

	for _, filter := range f.filters {
		ri, foundReq, connExists := filter.connections.Take(connID, respInfo)
		if !connExists {
			continue
		}
		if !foundReq {
			return nil, types.RequestInfo{}, errors.New("no matching DNS request found")
		}

		connFilter = filter
		reqInfo = ri
		break
	}
	if connFilter == nil {
		return nil, types.RequestInfo{}, errors.New("unknown connection")
	}

	return connFilter, reqInfo, nil
}

func newErrorCallback(logger *zap.Logger) nfqueue.ErrorFunc {
	return func(err error) int {
		// skip noisy errors that aren't important when exiting
		var nerr *netlink.OpError
		if errors.As(err, &nerr) {
			if strings.Contains(err.Error(), "i/o timeout") ||
				strings.Contains(err.Error(), "use of closed file") {
				return 0
			}
		}

		logger.Error("netlink error", zap.Error(err))

		return 0
	}
}
