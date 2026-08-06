package main

// NOTE: This file is mostly AI generated and was cleaned up and
// reviewed by a human.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"
	"codeberg.org/miekg/dns/rdata"
	"github.com/BurntSushi/toml"
	"github.com/matryer/is"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"pgregory.net/rapid"

	egresseddie "github.com/capnspacehook/egress-eddie"
)

// canaryDomain is queried by every scenario and can never be allowed by a
// generated starting config, so a run that proposes nothing is always a
// failure rather than traffic that happened to already be permitted.
const canaryDomain = "canary.test"

// answerTTL is the TTL of every generated answer. It sits inside the default
// minTTL/maxTTL window so clamping never changes it.
const answerTTL = 300

var (
	// Patterns a generated starting config allows. Everything else a scenario
	// queries has to be learned from Egress Eddie's logs.
	seedPatterns = []string{"allowed.test", "*.corp.test"}
	seedTargets  = []string{"origin.corp.test"}

	// Names traffic is generated for. Some are covered by a seed pattern and
	// so must never be proposed; the rest must be.
	trafficDomains = []string{
		"allowed.test",
		"mail.corp.test",
		"api.blocked.test",
		"cdn.blocked.test",
		"svc.internal.test",
	}
	trafficTargets = []string{
		"origin.corp.test",
		"edge.cdn.test",
		"relay.mail.test",
	}

	// Clients the generated requests come from, so the "conn.src" field the
	// summary attributes rejections with is exercised.
	clientIPs = []netip.Addr{
		netip.MustParseAddr("192.168.1.10"),
		netip.MustParseAddr("192.168.4.89"),
	}

	// Globally routable addresses, which the answer-IP checks accept.
	answerIPv4s = []netip.Addr{
		netip.MustParseAddr("93.184.216.34"),
		netip.MustParseAddr("151.101.1.140"),
	}
	answerIPv6s = []netip.Addr{
		netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946"),
	}
	// deniedIP is private, so an answer carrying it is rejected for a reason
	// no domain or target entry can fix.
	deniedIP = netip.MustParseAddr("10.1.2.3")

	// Question types Egress Eddie allows. TXT is not among them and is used
	// to generate rejections that can't be fixed by allowing a name.
	questionTypes = []uint16{
		dns.TypeA,
		dns.TypeAAAA,
		dns.TypeCNAME,
		dns.TypeSRV,
		dns.TypeHTTPS,
		dns.TypeSVCB,
		dns.TypeMX,
	}
)

func TestProposedConfig(t *testing.T) {
	t.Parallel()

	rapid.Check(t, testProposedConfig)
}

func FuzzProposedConfig(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(testProposedConfig))
}

// testProposedConfig runs real DNS traffic through a real Egress Eddie filter
// in permissive mode, feeds the logs it writes to ee-configgen, and replays the
// same traffic against the config ee-configgen proposes. Everything the tool
// could have fixed must then be allowed for real.
//
// Nothing here models what Egress Eddie logs or how it decides: the traffic is
// judged by whether the client got the resolver's answer back. A rejection
// reason ee-configgen stops recognizing, a log field either side renames, or a
// name the tool normalizes differently all surface as traffic that is still
// blocked after the proposal is applied.
func testProposedConfig(t *rapid.T) {
	s := GenScenario().Draw(t, "scenario")

	// Run Egress Eddie in permissive mode over the generated traffic, which
	// is how the tool's usage text tells operators to collect logs.
	logs, _ := s.serve(t, s.startingConfig(t), true)

	findings, stats, err := parseLogs(strings.NewReader(logs))
	if err != nil {
		t.Fatalf("parsing logs: %v", err)
	}
	s.assertStats(t, stats, logs)
	s.assertFindings(t, findings)

	// ee-configgen builds on the config Egress Eddie was running with, or on
	// nothing at all when an operator is bootstrapping one.
	existing := s.toolConfig(t)
	proposed, newFilters, _, provenance := buildConfig(existing, findings)
	s.assertCanary(t, proposed)
	s.assertAllowAllUntouched(t, proposed)
	s.assertChainedOwnersAreTargets(t, proposed)

	confBytes := s.encode(t, proposed, newFilters, provenance)

	// Replay the same traffic against the proposal, enforcing this time.
	replayLogs, replay := s.serve(t, confBytes, false)
	for i, e := range s.exchanges {
		if replay[i].accepted {
			continue
		}
		if e.fixable {
			t.Fatalf("exchange %d (%s %s on %q) is still blocked by the proposed config:\n%s\nproposed:\n%s",
				i, rrTypeName(e.qtype), e.name, e.filter, logs, confBytes)
		}

		// Traffic that is still blocked has to be visible to ee-configgen. If
		// it can't recognize the rejection it can't propose anything for it,
		// and the operator is left with traffic that fails silently.
		_, stats, err := parseLogs(strings.NewReader(replay[i].logs))
		if err != nil {
			t.Fatalf("parsing the log of exchange %d: %v", i, err)
		}
		if stats.rejected == 0 {
			t.Fatalf("exchange %d (%s %s on %q) was blocked but ee-configgen found no rejection in its log:\n%s",
				i, rrTypeName(e.qtype), e.name, e.filter, replay[i].logs)
		}
	}

	// With the traffic allowed there is nothing left to learn from it, so a
	// second pass over the replay must propose no new names.
	replayFindings, _, err := parseLogs(strings.NewReader(replayLogs))
	if err != nil {
		t.Fatalf("parsing replay logs: %v", err)
	}

	wantConfig := decodeConfig(t, confBytes)
	again, againNew, _, _ := buildConfig(wantConfig, replayFindings)
	if len(againNew) != 0 {
		t.Fatalf("second pass created filters %v:\n%s", againNew, replayLogs)
	}
	for _, want := range wantConfig.Filters {
		got := filterByName(again, want.Name)
		if got == nil {
			t.Fatalf("second pass dropped filter %q", want.Name)
		}
		if !slices.Equal(want.AllowedDomains, got.AllowedDomains) {
			t.Fatalf("second pass changed filter %q allowedDomains: want %v got %v:\n%s", want.Name, want.AllowedDomains, got.AllowedDomains, replayLogs)
		}
		if !slices.Equal(want.AllowedTargets, got.AllowedTargets) {
			t.Fatalf("second pass changed filter %q allowedTargets: want %v got %v:\n%s", want.Name, want.AllowedTargets, got.AllowedTargets, replayLogs)
		}
	}
}

// --- scenarios ---------------------------------------------------------------

// scenario is a generated Egress Eddie deployment: the filters it was running
// with and the traffic that went through them.
type scenario struct {
	filters   []egresseddie.FilterOptions
	exchanges []exchange
	// buildOnConfig is true when ee-configgen is given the config Egress
	// Eddie was running with; otherwise it proposes one from scratch, which
	// is how an operator bootstraps with no -config flag.
	buildOnConfig bool
}

// exchange is one request and the response the upstream resolver answers it
// with. It is described rather than built so the same traffic can be replayed:
// the filter rewrites both messages in place.
type exchange struct {
	filter  string
	client  netip.Addr
	name    string
	qtype   uint16
	answers []answerRR
	// extra adds an additional record to the request, which Egress Eddie
	// rejects outright.
	extra bool
	// malformed sends the request with the response bit set, which Egress
	// Eddie rejects before it can forward anything.
	malformed bool
	// fixable is false when the exchange breaks a rule that no domain or
	// target entry can fix, so it may still be blocked after the proposal is
	// applied.
	fixable bool
}

// answerRR describes one answer record. Only one of ip and target is used,
// depending on the RR type.
type answerRR struct {
	owner  string
	rrType uint16
	ip     netip.Addr
	target string
}

func GenScenario() *rapid.Generator[*scenario] {
	return rapid.Custom(func(t *rapid.T) *scenario {
		s := &scenario{
			buildOnConfig: rapid.Bool().Draw(t, "buildOnConfig"),
		}
		for i := range rapid.IntRange(1, 2).Draw(t, "numFilters") {
			s.filters = append(s.filters, GenFilterOptions(i, !s.buildOnConfig).Draw(t, "filter"))
		}

		// The canary is queried first so every scenario has at least one
		// rejection that ee-configgen has to turn into an allowed domain.
		s.exchanges = append(s.exchanges, exchange{
			filter:  s.filters[0].Name,
			client:  clientIPs[0],
			name:    canaryDomain,
			qtype:   dns.TypeA,
			answers: []answerRR{{owner: canaryDomain, rrType: dns.TypeA, ip: answerIPv4s[0]}},
			fixable: true,
		})
		for range rapid.IntRange(0, 8).Draw(t, "numExchanges") {
			s.exchanges = append(s.exchanges, GenExchange(s.filters).Draw(t, "exchange"))
		}

		return s
	})
}

// GenFilterOptions draws a filter for the config Egress Eddie starts out with.
//
// A proposal built from scratch can only contain what the logs mention, and
// the logs only mention traffic that was blocked, so a bootstrapping scenario
// starts from an allowlist nothing queries: everything it generates then has
// to be learned. A scenario that builds on the running config instead starts
// from patterns that cover some of the traffic, which the tool must recognize
// as already allowed and leave alone.
func GenFilterOptions(i int, bootstrap bool) *rapid.Generator[egresseddie.FilterOptions] {
	return rapid.Custom(func(t *rapid.T) egresseddie.FilterOptions {
		opts := egresseddie.FilterOptions{
			Name:       fmt.Sprintf("filter-%d", i),
			ListenPort: uint16(5300 + i),
			Options: egresseddie.Options{
				// The action only decides what a blocked client is told, which
				// the replay reads as "not allowed" either way.
				DisallowedAction: rapid.SampledFrom([]string{"drop", "refusedRcode", "nxdomainRcode"}).Draw(t, "action"),
			},
			SubFilterOptions: egresseddie.SubFilterOptions{
				AllowedDomains: []string{"unqueried.test"},
			},
		}
		if bootstrap {
			return opts
		}

		// A filter that allows every domain: ee-configgen must recognize there
		// is nothing to learn for it and leave it untouched. Only a non-first
		// filter is drawn this way so the canary (always on the first filter)
		// still has something that blocks it.
		if i > 0 && rapid.Bool().Draw(t, "allowAll") {
			opts.AllowAllDomains = true
			opts.AllowedDomains = nil
			return opts
		}

		opts.AllowedDomains = []string{rapid.SampledFrom(seedPatterns).Draw(t, "allowedDomain")}
		if rapid.Bool().Draw(t, "allowTarget") {
			opts.AllowedTargets = []string{rapid.SampledFrom(seedTargets).Draw(t, "allowedTarget")}
		}

		return opts
	})
}

func GenExchange(filters []egresseddie.FilterOptions) *rapid.Generator[exchange] {
	return rapid.Custom(func(t *rapid.T) exchange {
		names := make([]string, len(filters))
		for i := range filters {
			names[i] = filters[i].Name
		}

		e := exchange{
			filter:  rapid.SampledFrom(names).Draw(t, "filter"),
			client:  rapid.SampledFrom(clientIPs).Draw(t, "client"),
			qtype:   rapid.SampledFrom(questionTypes).Draw(t, "qtype"),
			fixable: true,
		}
		base := rapid.SampledFrom(trafficDomains).Draw(t, "domain")
		e.name = questionName(t, e.qtype, base)
		e.answers = genAnswers(t, &e)

		// One exchange in four breaks a rule that allowing a name can't fix,
		// so the proposal has to be judged on what it does fix.
		if rapid.IntRange(0, 3).Draw(t, "flawed") != 0 {
			return e
		}
		switch rapid.SampledFrom([]string{"questionType", "additionalRecord", "invalidName", "deniedAnswerIP", "malformedRequest"}).Draw(t, "flaw") {
		case "questionType":
			// TXT is not a question type Egress Eddie allows through. A TXT
			// answer would be rejected for its RR type as well, so the answer
			// is replaced to keep the question type the only thing wrong.
			e.qtype, e.name, e.fixable = dns.TypeTXT, base, false
			e.answers = nil
			if rapid.Bool().Draw(t, "txtAnswer") {
				e.answers = []answerRR{{owner: base, rrType: dns.TypeA, ip: answerIPv4s[0]}}
			}
		case "additionalRecord":
			e.extra, e.fixable = true, false
		case "invalidName":
			// An underscore anywhere but the start of a label makes the name
			// illegal, so it can never be a config entry. The answers are
			// dropped so the invalid question is the only rejection: a target
			// answer here would hang off a question that isn't a usable
			// domain, and so legitimately has no parent to attribute it to.
			e.name, e.answers, e.fixable = "bad_label."+base, nil, false
		case "malformedRequest":
			// A response sent as a request. It is rejected before it can be
			// forwarded, which is the only time Egress Eddie reports the
			// rejection against the request rather than the response.
			e.malformed, e.fixable = true, false
		case "deniedAnswerIP":
			for i := range e.answers {
				if e.answers[i].ip.IsValid() {
					e.answers[i].ip, e.fixable = deniedIP, false
				}
			}
		}

		return e
	})
}

// questionName shapes a question name for its type: SRV, SVCB and HTTPS names
// carry "_service._proto" prefix labels, which Egress Eddie matches as part of
// the name rather than stripping.
func questionName(t *rapid.T, qtype uint16, base string) string {
	switch qtype {
	case dns.TypeSRV:
		return "_sip._tcp." + base
	case dns.TypeSVCB:
		return "_dns." + base
	case dns.TypeHTTPS:
		if rapid.Bool().Draw(t, "prefixedHTTPS") {
			return "_443._https." + base
		}
		return base
	default:
		return base
	}
}

// genAnswers draws the answer section. The first record answers the question
// itself; anything after it hangs off the previous record's target, the way
// the address record at the end of a CNAME chain does.
func genAnswers(t *rapid.T, e *exchange) []answerRR {
	if rapid.IntRange(0, 4).Draw(t, "noAnswers") == 0 {
		return nil
	}

	first := answerRR{owner: e.name, rrType: e.qtype}
	switch e.qtype {
	case dns.TypeA:
		first.ip = rapid.SampledFrom(answerIPv4s).Draw(t, "answerIPv4")
	case dns.TypeAAAA:
		first.ip = rapid.SampledFrom(answerIPv6s).Draw(t, "answerIPv6")
	default:
		first.target = rapid.SampledFrom(trafficTargets).Draw(t, "target")
	}
	answers := []answerRR{first}

	if first.target != "" && rapid.Bool().Draw(t, "chained") {
		answers = append(answers, answerRR{
			owner:  first.target,
			rrType: dns.TypeA,
			ip:     rapid.SampledFrom(answerIPv4s).Draw(t, "chainedIPv4"),
		})
	}

	// An answer whose owner has nothing to do with the question, which a
	// resolver has no business returning. Egress Eddie rejects the owner name
	// on its own, and only allowing that name as a domain fixes it: an owner
	// is never matched against a filter's allowed targets.
	if rapid.IntRange(0, 3).Draw(t, "unrelatedOwner") == 0 {
		answers = append(answers, answerRR{
			owner:  rapid.SampledFrom(trafficDomains).Draw(t, "unrelatedOwnerName"),
			rrType: dns.TypeA,
			ip:     rapid.SampledFrom(answerIPv4s).Draw(t, "unrelatedOwnerIPv4"),
		})
	}

	return answers
}

// request builds the request as it arrives from the client.
func (e *exchange) request() *dns.Msg {
	req := dns.NewMsg(e.name, e.qtype)
	if e.malformed {
		req.Response = true
	}
	if e.extra {
		req.Extra = []dns.RR{&dns.TXT{
			Hdr: dns.Header{Name: dnsutil.Fqdn(e.name), Class: dns.ClassINET, TTL: answerTTL},
			TXT: rdata.TXT{Txt: []string{"v=spf1"}},
		}}
	}

	return req
}

// response builds the response the upstream resolver answers with.
func (e *exchange) response() *dns.Msg {
	resp := dns.NewMsg(e.name, e.qtype)
	resp.Response = true
	resp.RecursionAvailable = true
	for _, a := range e.answers {
		resp.Answer = append(resp.Answer, a.rr())
	}

	return resp
}

func (a answerRR) rr() dns.RR {
	hdr := dns.Header{Name: dnsutil.Fqdn(a.owner), Class: dns.ClassINET, TTL: answerTTL}
	target := dnsutil.Fqdn(a.target)

	switch a.rrType {
	case dns.TypeA:
		return &dns.A{Hdr: hdr, A: rdata.A{Addr: a.ip}}
	case dns.TypeAAAA:
		return &dns.AAAA{Hdr: hdr, AAAA: rdata.AAAA{Addr: a.ip}}
	case dns.TypeCNAME:
		return &dns.CNAME{Hdr: hdr, CNAME: rdata.CNAME{Target: target}}
	case dns.TypeSRV:
		return &dns.SRV{Hdr: hdr, SRV: rdata.SRV{Priority: 1, Weight: 1, Port: 443, Target: target}}
	case dns.TypeHTTPS:
		return &dns.HTTPS{SVCB: dns.SVCB{Hdr: hdr, SVCB: rdata.SVCB{Target: target}}}
	case dns.TypeSVCB:
		return &dns.SVCB{Hdr: hdr, SVCB: rdata.SVCB{Target: target}}
	case dns.TypeMX:
		return &dns.MX{Hdr: hdr, MX: rdata.MX{Preference: 10, Mx: target}}
	default:
		panic(fmt.Sprintf("no answer builder for RR type %d", a.rrType))
	}
}

// --- running Egress Eddie ----------------------------------------------------

// exchangeResult is what came of one exchange: whether the client got the
// resolver's own answer back, and everything Egress Eddie logged while
// handling it.
type exchangeResult struct {
	accepted bool
	logs     string
}

// serve runs every exchange through a real Egress Eddie filter configured with
// conf and returns everything it logged, plus the result of each exchange. An
// exchange counts as allowed when the client gets the resolver's own answer
// back, which is deliberately independent of the log lines the tool is being
// checked against.
func (s *scenario) serve(t *rapid.T, conf []byte, permissive bool) (string, []exchangeResult) {
	t.Helper()

	config, err := egresseddie.ParseConfigBytes(conf)
	if err != nil {
		t.Fatalf("parsing config: %v\n%s", err, conf)
	}

	sender := new(egresseddie.MockSender)
	config.SetSender(sender)
	config.SetEnforcer(func(string, *zap.Logger) egresseddie.Enforcer {
		return egresseddie.NewMockEnforcer(zap.NewNop())
	})

	var logs bytes.Buffer
	servers, err := egresseddie.CreateFilters(newLogger(&logs), config, permissive, false)
	if err != nil {
		t.Fatalf("creating servers: %v", err)
	}
	t.Cleanup(func() { egresseddie.CloseFilters(servers) })

	handlers := make(map[string]dns.Handler, len(servers))
	for _, srv := range servers {
		handlers[srv.Name()] = srv.Handler()
	}

	results := make([]exchangeResult, len(s.exchanges))
	for i, e := range s.exchanges {
		handler, ok := handlers[e.filter]
		if !ok {
			t.Fatalf("no filter named %q in config:\n%s", e.filter, conf)
		}

		sender.Prepare("tcp", true, true, e.response(), nil)
		w := egresseddie.NewMockResponseWriter("tcp")
		w.SetAddrs(e.client, e.client)
		start := logs.Len()
		handler.ServeDNS(t.Context(), w, e.request())

		results[i] = exchangeResult{
			accepted: s.wasAccepted(t, &e, sender, w),
			logs:     logs.String()[start:],
		}
	}

	return logs.String(), results
}

// wasAccepted reports whether the client received the resolver's answer
// unchanged, meaning the exchange was allowed all the way through.
func (s *scenario) wasAccepted(t *rapid.T, e *exchange, sender *egresseddie.MockSender, w *egresseddie.MockResponseWriter) bool {
	t.Helper()

	if !sender.Called() {
		return false
	}
	resp, err := w.Response()
	if err != nil {
		// A dropped request is answered with nothing at all.
		return false
	}

	return resp.Rcode == dns.RcodeSuccess && len(resp.Answer) == len(e.answers)
}

// newLogger builds the logger Egress Eddie writes its JSON logs with. It
// mirrors cmd/egress-eddie's buildLogger, but writes to w instead of a file.
func newLogger(w io.Writer) *zap.Logger {
	cfg := zap.NewProductionConfig()
	cfg.EncoderConfig.TimeKey = "time"
	cfg.EncoderConfig.EncodeTime = zapcore.RFC3339NanoTimeEncoder

	return zap.New(zapcore.NewCore(zapcore.NewJSONEncoder(cfg.EncoderConfig), zapcore.AddSync(w), cfg.Level))
}

// --- configs -----------------------------------------------------------------

// startingConfig is the config Egress Eddie is run with to collect the logs.
func (s *scenario) startingConfig(t *rapid.T) []byte {
	t.Helper()

	return encodeConfig(t, &egresseddie.Config{
		TableName: "egress-eddie",
		Filters:   s.filters,
	})
}

// toolConfig is the config ee-configgen builds its proposal on top of: the one
// Egress Eddie was running with, decoded exactly as the tool's -config flag
// decodes it, or an empty one when the tool is asked to start from scratch.
func (s *scenario) toolConfig(t *rapid.T) *egresseddie.Config {
	t.Helper()

	if !s.buildOnConfig {
		return &egresseddie.Config{}
	}
	return decodeConfig(t, s.startingConfig(t))
}

// encode writes the proposal out the way run does, then fills in the two
// things the tool leaves for the operator: the placeholder listenPort of every
// filter it created, and the global settings it has no way to know when it
// isn't given a config to build on.
func (s *scenario) encode(t *rapid.T, proposed *egresseddie.Config, newFilters []string, provenance map[string]map[string][]string) []byte {
	t.Helper()

	var body bytes.Buffer
	enc := toml.NewEncoder(&body)
	enc.Indent = ""
	if err := enc.Encode(proposed); err != nil {
		t.Fatalf("encoding proposed config: %v", err)
	}
	text := prettifyArrays(body.String(), provenance)

	// Every target the tool added must say which question it was resolved
	// under; an empty provenance means it lost track of the questions.
	for _, targets := range provenance {
		for target, parents := range targets {
			comment := fmt.Sprintf("%q, # from %s", target, strings.Join(parents, ", "))
			if !strings.Contains(text, comment) {
				t.Fatalf("proposed config is missing %q:\n%s", comment, text)
			}
		}
	}

	config := decodeConfig(t, []byte(text))
	if config.TableName == "" {
		config.TableName = "egress-eddie"
	}
	for i := range config.Filters {
		// A filter whose traffic was rejected for reasons no name can fix is
		// proposed with an empty allowlist, which Egress Eddie won't load;
		// give it back the placeholder it started from.
		if len(config.Filters[i].AllowedDomains) == 0 && !config.Filters[i].AllowAllDomains {
			config.Filters[i].AllowedDomains = []string{"unqueried.test"}
		}
	}
	for _, name := range newFilters {
		f := filterByName(config, name)
		if f == nil {
			t.Fatalf("proposed config has no filter %q:\n%s", name, text)
		}
		if f.ListenPort != 0 {
			t.Fatalf("filter %q was created with listenPort %d, want the placeholder 0", name, f.ListenPort)
		}
		f.ListenPort = s.listenPort(t, name)
	}

	return encodeConfig(t, config)
}

// listenPort returns the port the named filter was really listening on.
func (s *scenario) listenPort(t *rapid.T, name string) uint16 {
	t.Helper()

	for _, f := range s.filters {
		if f.Name == name {
			return f.ListenPort
		}
	}
	t.Fatalf("no filter named %q", name)

	return 0
}

func encodeConfig(t *rapid.T, config *egresseddie.Config) []byte {
	t.Helper()

	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(config); err != nil {
		t.Fatalf("encoding config: %v", err)
	}

	return buf.Bytes()
}

// decodeConfig decodes a config without validating it, the way ee-configgen
// reads the config it was pointed at.
func decodeConfig(t *rapid.T, conf []byte) *egresseddie.Config {
	t.Helper()

	config := new(egresseddie.Config)
	if _, err := toml.Decode(string(conf), config); err != nil {
		t.Fatalf("decoding config: %v\n%s", err, conf)
	}

	return config
}

func filterByName(config *egresseddie.Config, name string) *egresseddie.FilterOptions {
	for i := range config.Filters {
		if config.Filters[i].Name == name {
			return &config.Filters[i]
		}
	}

	return nil
}

// --- assertions --------------------------------------------------------------

// assertStats checks that ee-configgen could account for every line Egress
// Eddie wrote. A line it can't parse, or a run with no rejections at all,
// means the two have stopped agreeing on what a log looks like.
func (s *scenario) assertStats(t *rapid.T, stats logStats, logs string) {
	t.Helper()

	if stats.skippedLines != 0 {
		t.Fatalf("%d log lines could not be parsed:\n%s", stats.skippedLines, logs)
	}
	if stats.parsed != stats.lines {
		t.Fatalf("parsed %d of %d log lines:\n%s", stats.parsed, stats.lines, logs)
	}
	if stats.rejected == 0 {
		// The canary is always queried and can never be allowed.
		t.Fatalf("no rejections found in %d log lines:\n%s", stats.lines, logs)
	}
}

// assertFindings checks the fields ee-configgen groups and explains rejections
// by. They don't change the proposal, so nothing else in this test would
// notice if Egress Eddie stopped logging them.
func (s *scenario) assertFindings(t *rapid.T, findings map[string]*filterFindings) {
	t.Helper()

	for name, ff := range findings {
		// Rejections are grouped by the filter that made them.
		if !slices.ContainsFunc(s.filters, func(f egresseddie.FilterOptions) bool { return f.Name == name }) {
			t.Fatalf("rejections attributed to unknown filter %q", name)
		}

		// Every rejection Egress Eddie logs says why. A note claiming
		// otherwise means ee-configgen couldn't read the field the reasons
		// were in; the text mirrors ingest's fallback for an entry with none.
		for _, n := range ff.notes {
			if strings.HasPrefix(n.text, "rejected with no reason logged") {
				t.Fatalf("filter %q: ee-configgen could not read the reason of %d rejections", name, n.count)
			}
		}

		for _, c := range ff.candidates {
			if len(c.sources) == 0 {
				t.Fatalf("filter %q: candidate %q has no client attributed to it", name, c.name)
			}
			for src := range c.sources {
				if !slices.ContainsFunc(clientIPs, func(ip netip.Addr) bool { return ip.String() == src }) {
					t.Fatalf("filter %q: candidate %q attributed to unknown client %q", name, c.name, src)
				}
			}
			// Every target was resolved under some question.
			if c.isTarget() && len(c.parents) == 0 {
				t.Fatalf("filter %q: target %q has no parent domain", name, c.name)
			}
		}
	}
}

// assertCanary checks that the domain every scenario queries and no starting
// config allows was proposed.
func (s *scenario) assertCanary(t *rapid.T, proposed *egresseddie.Config) {
	t.Helper()

	name := s.exchanges[0].filter
	f := filterByName(proposed, name)
	if f == nil {
		t.Fatalf("proposed config has no filter %q", name)
	}
	if !slices.Contains(f.AllowedDomains, canaryDomain) {
		t.Fatalf("filter %q: %q was blocked but not proposed, allowedDomains: %v", name, canaryDomain, f.AllowedDomains)
	}
}

// assertAllowAllUntouched checks that every filter that already allowed all
// domains is left exactly as it was: still allow-all and with no allowlist
// entries proposed for it, since nothing it saw could ever have been blocked.
func (s *scenario) assertAllowAllUntouched(t *rapid.T, proposed *egresseddie.Config) {
	t.Helper()

	for _, f := range s.filters {
		if !f.AllowAllDomains {
			continue
		}
		pf := filterByName(proposed, f.Name)
		if pf == nil {
			t.Fatalf("proposed config dropped allow-all filter %q", f.Name)
		}
		if !pf.AllowAllDomains {
			t.Fatalf("proposed config cleared allowAllDomains on filter %q", f.Name)
		}
		if len(pf.AllowedDomains) != 0 || len(pf.AllowedTargets) != 0 {
			t.Fatalf("proposed config added entries to allow-all filter %q: domains %v, targets %v",
				f.Name, pf.AllowedDomains, pf.AllowedTargets)
		}
	}
}

// assertChainedOwnersAreTargets checks that a name no client ever asked for,
// which a response only reached by following an earlier answer's target, is
// proposed as an allowed target rather than an allowed domain. Egress Eddie
// lets such an owner name inherit the match result of the target it saw first,
// so the target entry alone unblocks the chain; proposing the name as an
// allowed domain would additionally let a client query it directly, which none
// of the traffic needed.
//
// The names a scenario chains to are drawn from trafficTargets, which shares no
// name with the trafficDomains it questions, so a chained owner is never also a
// question and can never legitimately need an allowedDomains entry.
func (s *scenario) assertChainedOwnersAreTargets(t *rapid.T, proposed *egresseddie.Config) {
	t.Helper()

	for _, e := range s.exchanges {
		for i := 1; i < len(e.answers); i++ {
			if e.answers[i].owner != e.answers[i-1].target {
				continue
			}
			f := filterByName(proposed, e.filter)
			if f == nil {
				t.Fatalf("proposed config has no filter %q", e.filter)
			}
			name := egresseddie.PrepareDomainName(e.answers[i].owner)
			if slices.Contains(f.AllowedDomains, name) {
				t.Fatalf("filter %q: %q was only ever reached as an answer target, but was proposed as an allowed domain: %v",
					e.filter, name, f.AllowedDomains)
			}
		}
	}
}

// rrTypeName names an RR type for failure messages.
func rrTypeName(rrType uint16) string {
	if name, ok := dns.TypeToString[rrType]; ok {
		return name
	}

	return fmt.Sprintf("TYPE%d", rrType)
}

// --- prefix-label stripping --------------------------------------------------

// TestPrefixLabelsNotStripped checks that ee-configgen proposes a rejected name
// with its leading underscore-prefixed labels intact, for every query type.
// Egress Eddie no longer strips those labels for any type, so the name it
// blocked is the name that has to be allowed; proposing the bare parent under
// it would mislead the operator, as the matchers are exact rather than
// subdomain and the parent can never unblock the name.
func TestPrefixLabelsNotStripped(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		qtype := rapid.SampledFrom(questionTypes).Draw(t, "qtype")
		base := rapid.SampledFrom(trafficDomains).Draw(t, "base")
		// Prefix labels of the kind Egress Eddie used to strip for SRV, HTTPS
		// and SVCB, drawn for every question type it allows.
		name := "_sip._tcp." + base

		s := &scenario{
			filters: []egresseddie.FilterOptions{{
				Name:       "filter-0",
				ListenPort: 5301,
				Options: egresseddie.Options{
					DisallowedAction: "drop",
				},
				// A bootstrap allowlist nothing queries, so name is blocked and
				// has to be learned from the logs.
				SubFilterOptions: egresseddie.SubFilterOptions{
					AllowedDomains: []string{"unqueried.test"},
				},
			}},
			exchanges: []exchange{{
				filter: "filter-0",
				client: clientIPs[0],
				name:   name,
				qtype:  qtype,
			}},
		}

		logs, _ := s.serve(t, s.startingConfig(t), true)
		findings, _, err := parseLogs(strings.NewReader(logs))
		if err != nil {
			t.Fatalf("parsing logs: %v\n%s", err, logs)
		}
		ff := findings["filter-0"]
		if ff == nil {
			t.Fatalf("no findings for filter-0:\n%s", logs)
		}

		// The bare parent must not be proposed: allowing it can't unblock a
		// verbatim-matched name.
		if hasDomainCandidate(ff, egresseddie.PrepareDomainName(base)) {
			t.Fatalf("%s %q: bare parent %q was proposed, but allowing it can't unblock the verbatim-matched name:\n%s",
				rrTypeName(qtype), name, base, logs)
		}
		if !hasDomainCandidate(ff, egresseddie.PrepareDomainName(name)) {
			t.Fatalf("%s %q: the name that was blocked was not proposed:\n%s", rrTypeName(qtype), name, logs)
		}
	})
}

// hasDomainCandidate reports whether ff holds a domain (non-target) candidate
// with the given normalized name.
func hasDomainCandidate(ff *filterFindings, name string) bool {
	for _, c := range ff.candidates {
		if !c.isTarget() && c.name == name {
			return true
		}
	}

	return false
}

// --- answer-only names -------------------------------------------------------

// reportedResponseRejected is a "response rejected" line Egress Eddie really
// wrote, kept verbatim so the field names ee-configgen reads are pinned to the
// ones log.go emits. A question the filter allowed was answered with a CNAME to
// a name it did not, and the AAAA that hangs off that CNAME carries the same
// name as its owner, so the entry rejects it twice: once as a target, once as
// an owner name.
const reportedResponseRejected = `{"level":"info","time":"2026-08-02T12:02:38.642534622-04:00","msg":"response rejected","filter.name":"filter","id":"236","conn.src":"1.1.1.1:34967","reasons":["owner domain name \"target.domain.net.\" in answer of RR type aaaa is not allowed","target domain name \"target.domain.net.\" in answer is not allowed"],"id":60770,"opcode":0,"flags":["qr","rd","ra"],"resp-code":"noerror","questions":[{"name":"example.com.","class":"in","type":"aaaa"}],"answers":[{"owner_name":"example.com.","target":"target.domain.net.","type":"cname","ttl":2210},{"owner_name":"target.domain.net.","ip":"2a04:4e42:77::644","type":"aaaa","ttl":597}]}`

// TestAnswerOnlyNamesAreTargets checks where a rejected name is proposed based
// on how the filter saw it. A name a response only reached through an answer's
// target belongs in allowedTargets, which is enough to unblock the whole chain;
// it moves to allowedDomains only once a client is seen querying it directly
// and being refused, because no target entry can unblock a question. An owner
// name nothing pointed at stays in allowedDomains, which is the only thing that
// can fix it.
func TestAnswerOnlyNamesAreTargets(t *testing.T) {
	t.Parallel()

	const (
		question  = "example.com."
		chained   = "target.domain.net."
		unrelated = "tracker.example.test."
	)

	directlyQueried := rejectionLog(t, msgRequestRejected, question, nil,
		[]string{fmt.Sprintf("domain name %q in question is not allowed", chained)})

	tests := []struct {
		name        string
		existing    []egresseddie.FilterOptions
		logs        []string
		wantDomains []string
		wantTargets []string
	}{
		{
			name:        "chained owner name is a target",
			logs:        []string{reportedResponseRejected},
			wantTargets: []string{"target.domain.net"},
		},
		{
			name: "a direct query moves it to allowed domains",
			existing: []egresseddie.FilterOptions{{
				Name:       "filter",
				ListenPort: 5301,
				SubFilterOptions: egresseddie.SubFilterOptions{
					AllowedDomains: []string{"example.com"},
					AllowedTargets: []string{"target.domain.net"},
				},
			}},
			logs:        []string{reportedResponseRejected, directlyQueried},
			wantDomains: []string{"example.com", "target.domain.net"},
		},
		{
			name: "an owner name nothing points at is a domain",
			logs: []string{rejectionLog(t, msgResponseRejected, question,
				[]map[string]any{
					{"owner_name": question, "ip": "93.184.216.34", "type": "aaaa"},
					{"owner_name": unrelated, "ip": "93.184.216.34", "type": "a"},
				},
				[]string{fmt.Sprintf("owner domain name %q in answer of RR type a is not allowed", unrelated)})},
			wantDomains: []string{"tracker.example.test"},
		},
		{
			name: "an MX exchange is a target",
			logs: []string{rejectionLog(t, msgResponseRejected, question,
				[]map[string]any{
					{"owner_name": question, "pref": 10, "name": chained, "type": "mx"},
					{"owner_name": chained, "ip": "93.184.216.34", "type": "a"},
				},
				[]string{fmt.Sprintf("owner domain name %q in answer of RR type a is not allowed", chained)})},
			wantTargets: []string{"target.domain.net"},
		},
		{
			name: "an NS name is not a target",
			// NS logs its RDATA under "name" the way MX does, but Egress Eddie
			// never matches it as a target, so a name reached that way can only
			// be allowed as a domain.
			logs: []string{rejectionLog(t, msgResponseRejected, question,
				[]map[string]any{
					{"owner_name": question, "name": unrelated, "type": "ns"},
					{"owner_name": unrelated, "ip": "93.184.216.34", "type": "a"},
				},
				[]string{fmt.Sprintf("owner domain name %q in answer of RR type a is not allowed", unrelated)})},
			wantDomains: []string{"tracker.example.test"},
		},
		{
			name: "the target reason alone is enough without answers",
			// An entry logged without an answer section still names the target
			// in a reason of its own, which is the same conclusion.
			logs: []string{rejectionLog(t, msgResponseRejected, question, nil, []string{
				fmt.Sprintf("owner domain name %q in answer of RR type aaaa is not allowed", chained),
				fmt.Sprintf("target domain name %q in answer is not allowed", chained),
			})},
			wantTargets: []string{"target.domain.net"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			is := is.New(t)

			findings, stats, err := parseLogs(strings.NewReader(strings.Join(tt.logs, "\n")))
			is.NoErr(err)
			is.Equal(len(tt.logs), stats.rejected) // every line is a rejection ee-configgen understands

			proposed, _, _, _ := buildConfig(&egresseddie.Config{Filters: tt.existing}, findings)
			f := filterByName(proposed, "filter")
			is.True(f != nil) // the filter the rejections were logged against is proposed

			is.Equal(tt.wantDomains, nilIfEmpty(f.AllowedDomains))
			is.Equal(tt.wantTargets, nilIfEmpty(f.AllowedTargets))
		})
	}
}

// nilIfEmpty normalizes an empty allowlist to nil so a table can spell "no
// entries" one way. Dropping the last name from a list leaves an allocated
// empty slice behind, which the TOML encoder omits just as it does a nil one.
func nilIfEmpty(names []string) []string {
	if len(names) == 0 {
		return nil
	}

	return names
}

// rejectionLog renders one of the rejection log lines Egress Eddie writes, in
// the shape log.go's dnsFields produces. The answer objects are spelled out by
// the caller so a field ee-configgen reads under the wrong name is caught here
// rather than only by the end-to-end test.
func rejectionLog(t *testing.T, msg, question string, answers []map[string]any, reasons []string) string {
	t.Helper()

	entry := map[string]any{
		"level":       "info",
		"msg":         msg,
		"filter.name": "filter",
		"conn.src":    "192.168.1.10:34967",
		"reasons":     reasons,
		"questions":   []map[string]any{{"name": question, "class": "in", "type": "aaaa"}},
	}
	if len(answers) > 0 {
		entry["answers"] = answers
	}

	line, err := json.Marshal(entry)
	if err != nil {
		t.Fatalf("marshaling log entry: %v", err)
	}

	return string(line)
}

// --- allow-all domains -------------------------------------------------------

// TestAllowAllDomains checks the allow-all short-circuit directly: a filter that
// already allows every domain has nothing to learn, so resolve proposes nothing
// for it and buildConfig leaves it untouched, even when the logs carry names
// that would be candidates for a normal filter. TestProposedConfig exercises the
// end-to-end path but can't drive this case with candidates present, because an
// allow-all filter blocks nothing and so produces none.
func TestAllowAllDomains(t *testing.T) {
	t.Parallel()

	newFindings := func() *filterFindings {
		ff := &filterFindings{
			name:       "filter-0",
			candidates: make(map[string]*candidate),
			notes:      make(map[string]*note),
		}
		addTestCandidate(ff, "blocked.test", false, nil)
		addTestCandidate(ff, "edge.cdn.test", true, []string{"cdn.blocked.test"})

		return ff
	}

	// A normal filter would propose both candidates, or the allow-all checks
	// below prove nothing.
	normal := &egresseddie.FilterOptions{
		Name:             "filter-0",
		SubFilterOptions: egresseddie.SubFilterOptions{AllowedDomains: []string{"unqueried.test"}},
	}
	if d, tg := newFindings().resolve(normal); len(d) == 0 || len(tg) == 0 {
		t.Fatalf("setup: a normal filter proposed domains %v, targets %v, want both non-empty", d, tg)
	}

	// resolve must short-circuit on an allow-all filter.
	allowAll := &egresseddie.FilterOptions{
		Name:             "filter-0",
		SubFilterOptions: egresseddie.SubFilterOptions{AllowAllDomains: true},
	}
	if d, tg := newFindings().resolve(allowAll); d != nil || tg != nil {
		t.Fatalf("allow-all filter: resolve proposed domains %v, targets %v, want none", d, tg)
	}

	// buildConfig must leave an existing allow-all filter exactly as it was.
	existing := &egresseddie.Config{
		TableName: "egress-eddie",
		Filters: []egresseddie.FilterOptions{{
			Name:             "filter-0",
			ListenPort:       5301,
			SubFilterOptions: egresseddie.SubFilterOptions{AllowAllDomains: true},
		}},
	}
	proposed, newFilters, _, _ := buildConfig(existing, map[string]*filterFindings{"filter-0": newFindings()})
	if len(newFilters) != 0 {
		t.Fatalf("buildConfig created filters %v for an allow-all config", newFilters)
	}
	f := filterByName(proposed, "filter-0")
	if f == nil {
		t.Fatal("buildConfig dropped filter-0")
	}
	if !f.AllowAllDomains {
		t.Fatal("buildConfig cleared allowAllDomains on filter-0")
	}
	if len(f.AllowedDomains) != 0 || len(f.AllowedTargets) != 0 {
		t.Fatalf("buildConfig added entries to allow-all filter-0: domains %v, targets %v", f.AllowedDomains, f.AllowedTargets)
	}
}

// --- subfilters --------------------------------------------------------------

// TestSubFilters checks how a filter's subfilters are taken into account: a
// name any of them allows is already allowed, a filter with a single subfilter
// has an unambiguous place for new names, and one with several does not, so it
// is reported for the operator to resolve by hand.
func TestSubFilters(t *testing.T) {
	t.Parallel()

	newFindings := func() *filterFindings {
		ff := &filterFindings{
			name:       "filter-0",
			candidates: make(map[string]*candidate),
			notes:      make(map[string]*note),
		}
		addTestCandidate(ff, "blocked.test", false, nil)
		addTestCandidate(ff, "web.test", false, nil)
		addTestCandidate(ff, "edge.cdn.test", true, []string{"cdn.blocked.test"})

		return ff
	}
	multi := []egresseddie.SubFilterOptions{
		{Name: "http", AllowedDomains: []string{"unqueried.test"}},
		{Name: "smtp", AllowedDomains: []string{"web.test"}},
	}

	domains, targets := newFindings().resolve(&egresseddie.FilterOptions{Name: "filter-0", SubFilters: multi})
	if slices.Contains(domains, "web.test") {
		t.Fatalf("proposed \"web.test\", which the second subfilter already allows: %v", domains)
	}
	if !slices.Contains(domains, "blocked.test") || !slices.Contains(targets, "edge.cdn.test") {
		t.Fatalf("names no subfilter allows were not proposed: domains %v, targets %v", domains, targets)
	}

	// A single subfilter is the only place new names can go.
	existing := &egresseddie.Config{Filters: []egresseddie.FilterOptions{{
		Name:       "filter-0",
		ListenPort: 5301,
		SubFilters: []egresseddie.SubFilterOptions{{Name: "http", AllowedDomains: []string{"unqueried.test"}}},
	}}}
	proposed, _, ambiguous, _ := buildConfig(existing, map[string]*filterFindings{"filter-0": newFindings()})
	if len(ambiguous) != 0 {
		t.Fatalf("filter with one subfilter was reported as ambiguous: %v", ambiguous)
	}
	sf := filterByName(proposed, "filter-0").SubFilters[0]
	if !slices.Contains(sf.AllowedDomains, "blocked.test") || !slices.Contains(sf.AllowedTargets, "edge.cdn.test") {
		t.Fatalf("names were not added to the only subfilter: domains %v, targets %v", sf.AllowedDomains, sf.AllowedTargets)
	}
	if n := len(existing.Filters[0].SubFilters[0].AllowedDomains); n != 1 {
		t.Fatalf("buildConfig wrote %d domains through to the config it was given", n)
	}

	// With several subfilters there is no telling which should allow the
	// names, so the filter is left alone and reported instead.
	existing = &egresseddie.Config{Filters: []egresseddie.FilterOptions{{
		Name:       "filter-0",
		ListenPort: 5301,
		SubFilters: multi,
	}}}
	proposed, _, ambiguous, _ = buildConfig(existing, map[string]*filterFindings{"filter-0": newFindings()})
	if !slices.Equal(ambiguous, []string{"filter-0"}) {
		t.Fatalf("filter with several subfilters was not reported as ambiguous: %v", ambiguous)
	}
	for _, sf := range filterByName(proposed, "filter-0").SubFilters {
		if len(sf.AllowedDomains) != 1 || len(sf.AllowedTargets) != 0 {
			t.Fatalf("subfilter %q was modified: domains %v, targets %v", sf.Name, sf.AllowedDomains, sf.AllowedTargets)
		}
	}
}

// addTestCandidate adds a synthetic candidate to ff the way ingest would, for
// tests that drive resolve/buildConfig without going through the logs.
func addTestCandidate(ff *filterFindings, name string, target bool, parents []string) {
	role := roleQuestion
	if target {
		role = roleTarget
	}
	c := &candidate{
		name:    name,
		roles:   role,
		count:   1,
		sources: map[string]int{"192.168.1.10": 1},
		parents: make(map[string]struct{}),
	}
	for _, p := range parents {
		c.parents[p] = struct{}{}
	}
	ff.candidates[name] = c
}
