// Command ee-configgen reads Egress Eddie's JSON log output and proposes an
// Egress Eddie config based on the traffic that was blocked.
//
// It is meant to be run after observing Egress Eddie in action, ideally with
// the "-insecure-permissive" flag so that traffic is logged but not actually
// dropped. It groups rejected DNS requests and responses by the filter that
// handled them (using the "filter.name" field that Egress Eddie stamps on
// every log line) and, for each filter, works out which domain names and DNS
// record types would need to be allowed for that traffic to succeed.
//
// If an existing config is supplied with -config, the proposal is built on top
// of it: settings for known filters are preserved, domains already permitted by
// existing patterns are not re-proposed, and filters that only appear in the
// logs are emitted as new stanzas with a placeholder listenPort for the
// operator to fill in.
//
// The proposed config is written to stdout (or -o); a human-readable summary of
// what was found, and why, is written to stderr.
package main

// NOTE: This file is mostly AI generated and was cleaned up and
// reviewed by a human.

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/capnspacehook/glob"

	egresseddie "github.com/capnspacehook/egress-eddie"
)

// Messages Egress Eddie logs when it rejects traffic. See filter.go's
// handleRequest.
const (
	msgRequestRejected  = "request rejected"
	msgResponseRejected = "response rejected"
)

// logEntry mirrors the subset of Egress Eddie's zap JSON log output that we
// care about. Unknown fields are ignored by encoding/json.
type logEntry struct {
	Level  string `json:"level"`
	Msg    string `json:"msg"`
	Filter string `json:"filter.name"`
	// Egress Eddie logs a single "reason" string for standalone errors
	// (e.g. malformed messages) and a "reasons" array when it aggregates
	// several validation failures for one request/response via its
	// errorGate. Either or both may be present on a rejection line.
	Reason  string   `json:"reason"`
	Reasons []string `json:"reasons"`
	// ConnSrc is the "IP:port" of the client whose traffic was filtered, as
	// stamped on every log line by Egress Eddie (see filter.go's "conn.src").
	ConnSrc   string        `json:"conn.src"`
	Questions []logQuestion `json:"questions"`
	Answers   []logAnswer   `json:"answers"`
}

// srcIP returns just the client IP from the "conn.src" field, dropping the
// port (and any surrounding brackets on IPv6). It returns "" if the field is
// empty or unparseable.
func (e *logEntry) srcIP() string {
	if e.ConnSrc == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(e.ConnSrc); err == nil {
		return host
	}
	return e.ConnSrc
}

// reasons returns every rejection reason on the entry, preferring the
// aggregated "reasons" array and falling back to the scalar "reason".
func (e *logEntry) reasons() []string {
	if len(e.Reasons) > 0 {
		return e.Reasons
	}
	if e.Reason != "" {
		return []string{e.Reason}
	}
	return nil
}

type logQuestion struct {
	Name  string `json:"name"`
	Class string `json:"class"`
	Type  string `json:"type"`
}

type logAnswer struct {
	OwnerName string `json:"owner_name"`
	Type      string `json:"type"`
	// Target is where a CNAME/SRV/HTTPS/SVCB answer points; MX logs its
	// exchange under "name" instead. See log.go's dnsRecord.
	Target string `json:"target"`
	Name   string `json:"name"`
}

// targetRRTypes are the answer types Egress Eddie resolves a target out of,
// named as rrTypeToString renders them. They mirror the switch in filter.go's
// validateAnswers. Only these types are consulted for a target: "name" is also
// the field NS, PTR, MB and friends log their RDATA under, and a name reached
// through one of those is not a target Egress Eddie would ever match.
var targetRRTypes = map[string]struct{}{
	"cname": {},
	"srv":   {},
	"https": {},
	"svcb":  {},
	"mx":    {},
}

// answerTargets returns the normalized names this response points at through
// the target of an answer. Egress Eddie logs the answer section of every
// response it rejects whether or not full DNS logging is on (see log.go's
// dnsFields), so this is available for every rejected response that had
// answers.
func (e *logEntry) answerTargets() map[string]struct{} {
	var targets map[string]struct{}
	for _, a := range e.Answers {
		if _, ok := targetRRTypes[strings.ToLower(a.Type)]; !ok {
			continue
		}
		name, ok := normalizeDomain(cmp.Or(a.Target, a.Name))
		if !ok {
			continue
		}
		if targets == nil {
			targets = make(map[string]struct{})
		}
		targets[name] = struct{}{}
	}

	return targets
}

// candidateRole is how a filter saw a name it rejected. A name can be seen
// several ways over a run of logs, so the roles of a candidate accumulate.
type candidateRole uint8

const (
	// roleQuestion means a client asked for the name directly and was refused.
	roleQuestion candidateRole = 1 << iota
	// roleOwner means the name was the owner name of an answer.
	roleOwner
	// roleTarget means the name was, or was pointed at by, the target of an
	// answer.
	roleTarget
)

// candidate is a domain name that a filter would need to allow, along with why
// we think so.
type candidate struct {
	name  string        // normalized: lowercased, no trailing dot
	roles candidateRole // every way the filter saw this name
	count int           // number of log entries that hit this candidate (not reasons)
	// sources counts, per client IP, how many log entries from that client hit
	// this candidate.
	sources map[string]int
	// parents holds the normalized question domains the name was seen under
	// (empty for names only ever seen in a question).
	parents map[string]struct{}
	sample  string // a sample raw reason, for the summary
}

// isTarget reports whether the name belongs in allowedTargets rather than
// allowedDomains.
//
// A name a client asked for directly always needs an allowedDomains entry:
// allowedTargets is only consulted for the target side of an answer, so no
// target entry can unblock a question. That is why a question rejection wins
// over every other role, and why a name proposed as a target moves to
// allowedDomains as soon as a direct query for it is seen and refused.
//
// A name the client never asked for and only ever reached through another
// answer's target is unblocked by an allowedTargets entry alone: Egress Eddie
// lets an owner name inherit the match result of a target it recorded earlier
// in the same response (see validateAnswers in filter.go), so allowing the
// target allows the rest of the chain hanging off it. Proposing such a name as
// an allowed domain would let a client query it directly, which the traffic
// never showed a need for.
//
// Anything left is an owner name the response never pointed at -- an
// out-of-bailiwick record a resolver has no business returning. An owner name
// is never matched against a filter's allowed targets, so only an
// allowedDomains entry can fix it.
func (c *candidate) isTarget() bool {
	if c.roles&roleQuestion != 0 {
		return false
	}

	return c.roles&roleTarget != 0
}

// filterFindings accumulates everything learned about one filter from the logs.
type filterFindings struct {
	name       string
	order      int                     // first-seen order, for stable output
	candidates map[string]*candidate   // keyed by normalized name
	rrTypes    map[string]*rrCandidate // keyed by canonical RR type name
	notes      map[string]*note        // rejections we can't turn into config, keyed by note text
}

// note records a rejection that can't be resolved by adding a domain name
// (an IP/CIDR denial, an unsupported query type, a malformed name, etc.).
type note struct {
	text    string
	count   int
	sources map[string]int
	sample  string
}

// rrCandidate is an RR type a filter would need to allow, and the evidence for
// it. Types allowedRRs won't accept become notes instead; see addRRType.
type rrCandidate struct {
	name    string // canonical, spelled as allowedRRs spells it
	count   int
	sources map[string]int
	parents map[string]struct{} // question domains it was needed under
	sample  string
}

func usage() {
	fmt.Fprint(os.Stderr, `ee-configgen proposes an Egress Eddie config from its JSON logs.

Usage:
  ee-configgen [-logs FILE] [-config FILE] [-o FILE]

The logs are best captured with Egress Eddie running in permissive mode
(-insecure-permissive) so that nothing is actually blocked while you exercise
the traffic you want to allow.

Flags:
`)
	flag.PrintDefaults()
	fmt.Fprint(os.Stderr, `

For more information, see https://github.com/capnspacehook/egress-eddie.
`[1:])
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "ee-configgen: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	flag.Usage = usage
	logPath := flag.String("logs", "-", `path to Egress Eddie's JSON log file ("-" for stdin)`)
	confPath := flag.String("config", "", "path to the current Egress Eddie config to build on top of (optional)")
	outPath := flag.String("o", "-", `path to write the proposed config to ("-" for stdout)`)
	printVersion := flag.Bool("version", false, "print version and build information and exit")
	flag.Parse()

	if *printVersion {
		info, ok := debug.ReadBuildInfo()
		if !ok {
			return errors.New("build information not found")
		}

		printVersionInfo(info)
		return nil
	}

	// Read logs.
	var logReader io.Reader
	if *logPath == "-" {
		logReader = os.Stdin
	} else {
		f, err := os.Open(*logPath)
		if err != nil {
			return fmt.Errorf("opening log file: %w", err)
		}
		defer f.Close()
		logReader = f
	}

	findings, stats, err := parseLogs(logReader)
	if err != nil {
		return err
	}

	// Read the existing config, if any.
	existing := &egresseddie.Config{}
	if *confPath != "" {
		md, err := toml.DecodeFile(*confPath, existing)
		if err != nil {
			return fmt.Errorf("parsing config %q: %w", *confPath, err)
		}
		if undec := md.Undecoded(); len(undec) > 0 {
			keys := make([]string, len(undec))
			for i, k := range undec {
				keys[i] = k.String()
			}
			fmt.Fprintf(os.Stderr, "warning: ignoring unknown config keys: %s\n", strings.Join(keys, ", "))
		}
	}

	proposed, newFilters, ambiguousFilters, proposals := buildConfig(existing, findings)

	// Encode the config body, then split out the names we added and annotate
	// each allowedTargets element with the parent domain(s) it came from; the
	// TOML encoder emits arrays inline and can't attach per-element comments, so
	// we expand them afterwards.
	var body bytes.Buffer
	enc := toml.NewEncoder(&body)
	// Keep keys under [[filters]] flush-left instead of indented; array
	// elements are still indented by prettifyArrays.
	enc.Indent = ""
	if err := enc.Encode(proposed); err != nil {
		return fmt.Errorf("encoding proposed config: %w", err)
	}

	emptyFilters := filtersMissingDomains(proposed)
	rrFilters := filtersWithProposedRRs(proposed, proposals)

	var buf bytes.Buffer
	writeHeader(&buf, *confPath, stats, newFilters, ambiguousFilters, emptyFilters, rrFilters)
	buf.WriteString(prettifyArrays(body.String(), proposals))

	if *outPath == "-" {
		if _, err := os.Stdout.Write(buf.Bytes()); err != nil {
			return err
		}
	} else {
		if err := os.WriteFile(*outPath, buf.Bytes(), 0o644); err != nil {
			return fmt.Errorf("writing proposed config: %w", err)
		}
		fmt.Fprintf(os.Stderr, "wrote proposed config to %s\n", *outPath)
	}

	writeSummary(os.Stderr, findings, stats, emptyFilters)
	return nil
}

// filtersMissingDomains names the filters of a proposed config that Egress
// Eddie would refuse to load because a subfilter has no allowed domains (see
// checkConfig). The logs can leave a filter in that state honestly: a rejected
// response proves its question was allowed by whatever config Egress Eddie was
// running with, so a filter whose traffic only ever failed on answer names has
// nothing to propose as a domain. Only the operator knows what the question
// was allowed by, so this is reported rather than guessed at.
func filtersMissingDomains(config *egresseddie.Config) []string {
	var names []string
	for i := range config.Filters {
		f := &config.Filters[i]
		for _, sf := range subFilterOpts(f) {
			if len(sf.AllowedDomains) == 0 && !sf.AllowAllDomains {
				names = append(names, f.Name)
				break
			}
		}
	}

	return names
}

// filtersWithProposedRRs returns the names of the filters an allowedRRs list
// was proposed for, in config order so the header is deterministic.
func filtersWithProposedRRs(config *egresseddie.Config, proposals map[string]*proposal) []string {
	var names []string
	for i := range config.Filters {
		name := config.Filters[i].Name
		if p := proposals[name]; p != nil && len(p.rrs) > 0 {
			names = append(names, name)
		}
	}

	return names
}

// logStats is diagnostic information about the parse, shown in the summary and
// the generated config's header.
type logStats struct {
	lines        int
	parsed       int
	rejected     int
	filtersSeen  int
	skippedLines int
}

func parseLogs(r io.Reader) (map[string]*filterFindings, logStats, error) {
	findings := make(map[string]*filterFindings)
	var stats logStats

	sc := bufio.NewScanner(r)
	// DNS log lines with full packet logging can be large; allow up to 8 MiB.
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)

	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		stats.lines++
		if len(line) == 0 || line[0] != '{' {
			continue
		}

		var e logEntry
		if err := json.Unmarshal(line, &e); err != nil {
			stats.skippedLines++
			continue
		}
		stats.parsed++

		if e.Msg != msgRequestRejected && e.Msg != msgResponseRejected {
			continue
		}
		stats.rejected++

		ff := findings[e.Filter]
		if ff == nil {
			ff = &filterFindings{
				name:       e.Filter,
				order:      len(findings),
				candidates: make(map[string]*candidate),
				rrTypes:    make(map[string]*rrCandidate),
				notes:      make(map[string]*note),
			}
			findings[e.Filter] = ff
		}
		ff.ingest(&e)
	}
	if err := sc.Err(); err != nil {
		return nil, stats, fmt.Errorf("reading logs: %w", err)
	}

	stats.filtersSeen = len(findings)
	return findings, stats, nil
}

// ingest classifies a rejected log entry into domain/target candidates or
// notes. A single entry may carry several reasons (one per failed answer, say),
// each of which is classified independently. Counting is per-entry: if several
// reasons on the same entry resolve to the same candidate or note, it is only
// counted as a single hit (and a single hit from the entry's source IP).
func (ff *filterFindings) ingest(e *logEntry) {
	var qname string
	if len(e.Questions) > 0 {
		qname = e.Questions[0].Name
	}
	src := e.srcIP()

	// seen dedupes candidates/notes within this one log entry so multiple
	// reasons naming the same thing don't inflate the hit count.
	seen := make(map[string]struct{})

	reasons := e.reasons()
	if len(reasons) == 0 {
		// A rejection with no reason shouldn't happen, but don't drop it
		// silently if it does.
		ff.addNote(fmt.Sprintf("rejected with no reason logged (for %s)", cmp.Or(qname, "<no question>")), "", src, seen)
		return
	}
	// If a sibling reason refused the question on a property of the message
	// rather than on its name, proposing that name is pointless.
	blocked := slices.ContainsFunc(reasons, blocksQuestionDomain)
	targets := entryTargets(e, reasons)

	for _, reason := range reasons {
		ff.ingestReason(reason, qname, src, seen, blocked, targets)
	}
}

// entryTargets returns every name the entry's response pointed at through an
// answer's target. The answer section is the accurate source, but a rejected
// target is also named by its own reason, which covers a rejection logged
// without answers -- an aggregated reason list is not guaranteed to come with
// one, and the two agree whenever both are present.
func entryTargets(e *logEntry, reasons []string) map[string]struct{} {
	targets := e.answerTargets()
	for _, reason := range reasons {
		if classifyReason(reason) != reasonTarget {
			continue
		}
		name, ok := normalizeDomain(firstQuoted(reason))
		if !ok {
			continue
		}
		if targets == nil {
			targets = make(map[string]struct{})
		}
		targets[name] = struct{}{}
	}

	return targets
}

// questionBlockers are the parts of Egress Eddie's rejection reasons that
// refuse a question on a property of the DNS message -- its class, opcode, or
// question count -- rather than on the name it carried. None of the three is
// configurable, so adding the question's domain to allowedDomains cannot make
// that traffic succeed.
//
// The question's RR type used to belong here too. It is configurable now
// (allowedRRs), so whether it blocks depends on the type; blocksQuestionDomain
// decides that separately.
var questionBlockers = []string{
	"question class ",
	"question opcode ",
	"questions present in request, expected 1",
}

// blocksQuestionDomain reports whether reason makes the question's own domain
// name an unactionable proposal on the same log entry.
//
// Only the question name is suppressed. Owner names and targets from the same
// entry's answers are still recorded: those are observations about the
// response, and a different, fixable exchange may depend on them -- a target
// first seen in an exchange that can never be unblocked is still the target a
// later SRV lookup needs. Message-level failures (malformed messages,
// additional records) are absent for the same reason: they say nothing about
// whether the name itself is worth allowing.
//
// Like classifyReason this inspects only the text before the first double
// quote, so a domain name containing a blocker's wording cannot trigger it.
func blocksQuestionDomain(reason string) bool {
	if rrType, question, ok := rrTypeFromReason(reason); ok {
		// A type allowedRRs accepts does not block: the name and the type are
		// usually both missing and get proposed together, so dropping the name
		// here would leave the exchange unfixable. A type it will not accept
		// can never be unblocked, so the name is not worth proposing. An
		// answer's type says nothing about the question's name either way.
		_, supported := egresseddie.SupportedRR(rrType)
		return question && !supported
	}

	prefix := reason
	if before, _, ok := strings.Cut(reason, "\""); ok {
		prefix = before
	}
	for _, blocker := range questionBlockers {
		if strings.Contains(prefix, blocker) {
			return true
		}
	}
	return false
}

// ingestReason turns one rejection reason into a candidate or a note. seen is
// the per-entry dedup set (see ingest). blocked reports whether a sibling
// reason on the same entry refused the question itself, in which case the
// question's domain is dropped rather than proposed (see blocksQuestionDomain).
// targets holds the names the entry's response pointed at (see entryTargets).
func (ff *filterFindings) ingestReason(reason, qname, src string, seen map[string]struct{}, blocked bool, targets map[string]struct{}) {
	quoted := firstQuoted(reason)

	kind := classifyReason(reason)
	if blocked && kind == reasonQuestionDomain {
		// The name is real, but allowing it would not unblock anything; the
		// blocking reason is recorded as a note in its own iteration, and that
		// note names the domain, so nothing is hidden from the operator. The
		// role is dropped along with it, so a question that can never be
		// unblocked doesn't pull a name out of allowedTargets either.
		return
	}

	switch kind {
	case reasonQuestionDomain:
		ff.addCandidate(cmp.Or(quoted, qname), roleQuestion, "", reason, src, seen)
	case reasonOwnerDomain:
		// An owner name the same response reached through an earlier answer's
		// target is a link in a chain rather than a name anyone asked for, so
		// it is a target too; see candidate.isTarget.
		name := cmp.Or(quoted, qname)
		role := roleOwner
		if normalized, ok := normalizeDomain(name); ok {
			if _, isTarget := targets[normalized]; isTarget {
				role |= roleTarget
			}
		}
		ff.addCandidate(name, role, qname, reason, src, seen)
	case reasonTarget:
		// The question domain is the parent the target was resolved under.
		ff.addCandidate(quoted, roleTarget, qname, reason, src, seen)
	case reasonQuestionRRType, reasonAnswerRRType:
		ff.addRRType(reason, qname, src, seen)
	default:
		// Not fixable by allowing a domain name or an RR type (IP/CIDR denial,
		// malformed name, oversized message, an answer whose type doesn't match
		// the question's, an off-topic SOA, etc.). Record it so the operator can
		// decide what to do.
		ff.addReasonNote(reason, qname, src, seen)
	}
}

// addReasonNote records a reason we can't turn into config verbatim, tagged
// with the question it was seen under.
func (ff *filterFindings) addReasonNote(reason, qname, src string, seen map[string]struct{}) {
	ctx := qname
	if ctx == "" {
		ctx = "<no question>"
	}
	ff.addNote(fmt.Sprintf("%s (for %s)", reason, prepareName(qname, ctx)), reason, src, seen)
}

// addRRType records an RR type the filter would need to allow. A type
// allowedRRs won't accept can't be proposed, so it becomes a note instead --
// the same one the default branch of ingestReason writes.
func (ff *filterFindings) addRRType(reason, qname, src string, seen map[string]struct{}) {
	rrType, _, ok := rrTypeFromReason(reason)
	if !ok {
		ff.addReasonNote(reason, qname, src, seen)
		return
	}
	name, supported := egresseddie.SupportedRR(rrType)
	if !supported {
		ff.addReasonNote(reason, qname, src, seen)
		return
	}

	if ff.rrTypes == nil {
		ff.rrTypes = make(map[string]*rrCandidate)
	}
	c := ff.rrTypes[name]
	if c == nil {
		c = &rrCandidate{
			name:    name,
			sources: make(map[string]int),
			parents: make(map[string]struct{}),
			sample:  reason,
		}
		ff.rrTypes[name] = c
	}
	if p, ok := normalizeDomain(qname); ok {
		c.parents[p] = struct{}{}
	}

	// dedupe within this entry under a key that can't collide with a domain
	// candidate's, the way addNote's does
	key := "rrtype\x00" + name
	if _, dup := seen[key]; dup {
		return
	}
	seen[key] = struct{}{}
	c.count++
	if src != "" {
		c.sources[src]++
	}
}

// addCandidate records a candidate name and the role the filter saw it in.
// parent, if non-empty, is the question domain the name was seen under. src is
// the client IP (may be ""), and seen dedupes within a single log entry.
//
// Candidates are keyed by name alone: whether a name belongs in allowedDomains
// or allowedTargets is decided from every role it was ever seen in, not from
// the first one, so the two must not become separate candidates.
func (ff *filterFindings) addCandidate(rawName string, role candidateRole, parent, reason, src string, seen map[string]struct{}) {
	name, ok := normalizeDomain(rawName)
	if !ok {
		// A name we can't turn into a valid config entry; surface it as a note
		// rather than silently dropping it.
		ff.addNote(fmt.Sprintf("could not use rejected name %q: %s", rawName, reason), reason, src, seen)
		return
	}

	c := ff.candidates[name]
	if c == nil {
		c = &candidate{
			name:    name,
			sources: make(map[string]int),
			parents: make(map[string]struct{}),
			sample:  reason,
		}
		ff.candidates[name] = c
	}
	c.roles |= role
	// Record provenance regardless of dedup; it's a set, so repeats are
	// harmless and we want every parent the name appeared under.
	if p, ok := normalizeDomain(parent); ok {
		c.parents[p] = struct{}{}
	}

	if _, dup := seen[name]; dup {
		return
	}
	seen[name] = struct{}{}
	c.count++
	if src != "" {
		c.sources[src]++
	}
}

func (ff *filterFindings) addNote(text, sample, src string, seen map[string]struct{}) {
	n := ff.notes[text]
	if n == nil {
		n = &note{text: text, sources: make(map[string]int), sample: sample}
		ff.notes[text] = n
	}

	key := "note\x00" + text
	if _, dup := seen[key]; dup {
		return
	}
	seen[key] = struct{}{}
	n.count++
	if src != "" {
		n.sources[src]++
	}
}

type reasonKind int

const (
	reasonOther reasonKind = iota
	reasonQuestionDomain
	reasonOwnerDomain
	reasonTarget
	reasonQuestionRRType
	reasonAnswerRRType
)

// classifyReason maps an Egress Eddie rejection reason to what would fix it.
// The substrings come from the error strings in filter.go.
func classifyReason(reason string) reasonKind {
	// The RR type reasons name a type rather than a domain, so they carry no
	// quoted name for the prefix match below to key off. Match them first and
	// exactly; a type name can never look like one of the domain reasons.
	if _, question, ok := rrTypeFromReason(reason); ok {
		if question {
			return reasonQuestionRRType
		}
		return reasonAnswerRRType
	}

	// Egress Eddie always formats the offending domain name with %q, so the
	// discriminating words ("target", "owner domain name", "domain name") all
	// appear before the first double quote. Match only that prefix; otherwise a
	// domain name that itself contains a word like "target" (e.g. target.com in
	// a question rejection) would be misclassified and bucketed as a target.
	prefix := reason
	if before, _, ok := strings.Cut(reason, "\""); ok {
		prefix = before
	}
	switch {
	case strings.Contains(prefix, "target"):
		// "target domain name %q in answer is not allowed"
		// "validating target domain name %q in answer ..."
		return reasonTarget
	case strings.Contains(prefix, "owner domain name"):
		// "owner domain name %q in answer of RR type %s is not allowed"
		// "validating owner domain name %q in answer ..."
		return reasonOwnerDomain
	case strings.Contains(prefix, "domain name"):
		// "domain name %q in question is not allowed"
		// "validating domain name %q in question: ..."
		return reasonQuestionDomain
	default:
		return reasonOther
	}
}

// The shape of the RR type rejections Egress Eddie logs; see validateRequest
// and validateAnswers in filter.go. Unlike every other reason these name a
// type, not a domain, and the type is not quoted.
const (
	rrTypeReasonPrefix   = "disallowed RR type "
	rrTypeQuestionSuffix = " for question"
	rrTypeAnswerSuffix   = " for answer"
)

// rrTypeFromReason returns the RR type named by an RR type rejection, spelled
// as rrTypeToString renders it, and whether the type was the question's rather
// than an answer's.
//
// The reason is the only place that says which side was refused and which of
// the entry's types it was: the answer section carries every type the response
// held, not the one that was rejected, and allowedRRs replaces the defaults
// rather than adding to them, so a type proposed on a guess widens the policy
// the operator ends up with.
func rrTypeFromReason(reason string) (rrType string, question, ok bool) {
	rest, ok := strings.CutPrefix(reason, rrTypeReasonPrefix)
	if !ok {
		return "", false, false
	}
	if rrType, ok := strings.CutSuffix(rest, rrTypeQuestionSuffix); ok {
		return rrType, true, true
	}
	if rrType, ok := strings.CutSuffix(rest, rrTypeAnswerSuffix); ok {
		return rrType, false, true
	}

	return "", false, false
}

// firstQuoted returns the text between the first pair of double quotes in s, or
// "" if there isn't one. Egress Eddie quotes domain names in its reasons with
// %q, which survives JSON decoding as literal double quotes.
func firstQuoted(s string) string {
	i := strings.IndexByte(s, '"')
	if i < 0 {
		return ""
	}
	j := strings.IndexByte(s[i+1:], '"')
	if j < 0 {
		return ""
	}
	return s[i+1 : i+1+j]
}

// normalizeDomain turns a rejected name from a log into the domain a config
// entry would need to hold to match it again. Egress Eddie matches every name
// verbatim -- leading underscore-prefixed service/protocol labels included --
// so this only lowercases, drops the trailing dot and validates the result,
// reusing Egress Eddie's own PrepareDomainName and ValidDomainName so the
// normalization matches what the filter does.
func normalizeDomain(name string) (string, bool) {
	name = egresseddie.PrepareDomainName(strings.TrimSpace(name))
	if name == "" {
		return "", false
	}

	if err := egresseddie.ValidDomainName(name); err != nil {
		return "", false
	}
	return name, true
}

// prepareName returns a normalized form of name (see normalizeDomain) for
// display, falling back to def if it can't be normalized.
func prepareName(name, def string) string {
	if n, ok := normalizeDomain(name); ok {
		return n
	}
	return def
}

// proposal is what ee-configgen added to one filter, used to render the added
// names in their own commented block.
type proposal struct {
	domains map[string]struct{}
	targets map[string]struct{}
	// rrs holds the RR types added because the traffic needed them, which is
	// not every type written to allowedRRs: setting the key replaces the
	// default set, so the defaults get spelled out alongside them.
	rrs map[string]struct{}
	// parents holds the sorted parent domain(s) each target or RR type was
	// resolved under, for the comment its element gets.
	parents map[string][]string
}

// buildConfig merges log findings into the existing config, returning the
// proposed config, the names of filters that were newly created (which need a
// listenPort filled in), the names of filters whose findings couldn't be
// attributed to one of their subfilters (see proposalSubFilter), and what was
// added to each filter, keyed by filter name.
func buildConfig(existing *egresseddie.Config, findings map[string]*filterFindings) (*egresseddie.Config, []string, []string, map[string]*proposal) {
	out := *existing // copy globals
	out.Filters = slices.Clone(existing.Filters)

	byName := make(map[string]int, len(out.Filters))
	for i := range out.Filters {
		// clone the subfilters too so proposals aren't written through to
		// existing's filters
		out.Filters[i].SubFilters = slices.Clone(out.Filters[i].SubFilters)
		byName[out.Filters[i].Name] = i
	}

	var newFilters, ambiguousFilters []string
	proposals := make(map[string]*proposal)

	// Process filters in a stable order: existing first (config order), then
	// log-only filters by first-seen order.
	for _, ff := range sortedFindings(findings) {
		idx, ok := byName[ff.name]
		if !ok {
			// A filter that only appears in the logs. Create a stanza with a
			// placeholder listenPort (0 is invalid, forcing the operator to
			// set it).
			nf := egresseddie.FilterOptions{Name: ff.name}
			domains, targets := ff.resolve(&nf)
			nf.AllowedDomains = domains
			nf.AllowedTargets = targets
			rrs := setRRs(&nf.SubFilterOptions, ff.resolveRRs(&nf))
			out.Filters = append(out.Filters, nf)
			byName[ff.name] = len(out.Filters) - 1
			newFilters = append(newFilters, ff.name)
			ff.recordProposal(proposals, domains, targets, rrs)
			continue
		}

		f := &out.Filters[idx]
		domains, targets := ff.resolve(f)
		neededRRs := ff.resolveRRs(f)
		sf := proposalSubFilter(f)
		if sf == nil {
			if len(domains) > 0 || len(targets) > 0 || len(neededRRs) > 0 {
				ambiguousFilters = append(ambiguousFilters, ff.name)
			}
			continue
		}
		sf.AllowedDomains = mergeSorted(sf.AllowedDomains, domains)
		// an allowed domain subsumes a target entry of the same name, and
		// checkConfig rejects a subfilter that specifies both
		sf.AllowedTargets = removeNames(mergeSorted(sf.AllowedTargets, targets), domains)
		rrs := setRRs(sf, neededRRs)
		ff.recordProposal(proposals, domains, targets, rrs)
	}

	return &out, newFilters, ambiguousFilters, proposals
}

// subFilterOpts returns every subfilter a filter's allowed names live in. A
// filter that specifies none holds them in its own options, which Egress Eddie
// treats as a single implicit subfilter (see checkConfig).
func subFilterOpts(f *egresseddie.FilterOptions) []*egresseddie.SubFilterOptions {
	if len(f.SubFilters) == 0 {
		return []*egresseddie.SubFilterOptions{&f.SubFilterOptions}
	}

	opts := make([]*egresseddie.SubFilterOptions, len(f.SubFilters))
	for i := range f.SubFilters {
		opts[i] = &f.SubFilters[i]
	}
	return opts
}

// proposalSubFilter returns the subfilter proposed names should be added to, or
// nil if there is more than one to choose from: Egress Eddie stamps only the
// filter that rejected the traffic on its logs, so which of its subfilters
// ought to allow a name is a decision only the operator can make.
func proposalSubFilter(f *egresseddie.FilterOptions) *egresseddie.SubFilterOptions {
	switch len(f.SubFilters) {
	case 0:
		return &f.SubFilterOptions
	case 1:
		return &f.SubFilters[0]
	default:
		return nil
	}
}

// recordProposal records the names added to this filter, and the parent
// domain(s) each added target was resolved under, into props[filter].
func (ff *filterFindings) recordProposal(props map[string]*proposal, domains, targets, rrs []string) {
	if len(domains) == 0 && len(targets) == 0 && len(rrs) == 0 {
		return
	}

	p := props[ff.name]
	if p == nil {
		p = &proposal{
			domains: make(map[string]struct{}),
			targets: make(map[string]struct{}),
			rrs:     make(map[string]struct{}),
			parents: make(map[string][]string),
		}
		props[ff.name] = p
	}

	for _, d := range domains {
		p.domains[d] = struct{}{}
	}
	for _, t := range targets {
		p.targets[t] = struct{}{}
		c := ff.candidates[t]
		if c == nil {
			continue
		}
		if parents := sortedKeys(c.parents); len(parents) > 0 {
			p.parents[t] = parents
		}
	}
	for _, rr := range rrs {
		p.rrs[rr] = struct{}{}
		c := ff.rrTypes[rr]
		if c == nil {
			continue
		}
		if parents := sortedKeys(c.parents); len(parents) > 0 {
			p.parents[rr] = parents
		}
	}
}

// resolve turns a filter's candidates into the new domain and target names that
// should be added, skipping anything already permitted by f's existing
// patterns. A name is allowed if any of f's subfilters allows it, so all of
// them are consulted. The returned slices are sorted and de-duplicated.
func (ff *filterFindings) resolve(f *egresseddie.FilterOptions) (domains, targets []string) {
	var allowedDomains, allowedTargets []string
	for _, sf := range subFilterOpts(f) {
		// If a subfilter already allows every domain, no domain/target entry
		// can change anything; only notes (IP denials etc.) remain relevant.
		if sf.AllowAllDomains {
			return nil, nil
		}
		allowedDomains = append(allowedDomains, sf.AllowedDomains...)
		allowedTargets = append(allowedTargets, sf.AllowedTargets...)
	}

	domainMatchers := compileMatchers(allowedDomains)
	targetMatchers := compileMatchers(allowedTargets)

	matchedByDomain := func(name string) bool {
		for _, m := range domainMatchers {
			if m.Match(name) {
				return true
			}
		}
		return false
	}

	// Partition candidates in a single pass: resolve domains immediately (so
	// domainSet is complete) and defer targets, which need domainSet to be
	// fully built before they can be checked against it.
	domainSet := make(map[string]struct{})
	var targetCandidates []*candidate
	for _, c := range ff.candidates {
		if c.isTarget() {
			targetCandidates = append(targetCandidates, c)
			continue
		}
		if matchedByDomain(c.name) {
			continue
		}
		domainSet[c.name] = struct{}{}
	}

	targetSet := make(map[string]struct{})
	for _, c := range targetCandidates {
		// A target already covered by an allowed domain, an allowed target,
		// or one of the domains we're about to add, needs no target entry.
		if matchedByDomain(c.name) {
			continue
		}
		if _, ok := domainSet[c.name]; ok {
			continue
		}
		matched := false
		for _, m := range targetMatchers {
			if m.Match(c.name) {
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		targetSet[c.name] = struct{}{}
	}

	return sortedKeys(domainSet), sortedKeys(targetSet)
}

func compileMatchers(patterns []string) []glob.Glob {
	matchers := make([]glob.Glob, 0, len(patterns))
	for _, p := range patterns {
		// Egress Eddie compiles allowed domain/target patterns with '.' as the
		// separator; mirror that so wildcard scoping matches its behavior.
		g, err := glob.Compile(strings.ToLower(p), '.')
		if err != nil {
			continue
		}
		matchers = append(matchers, g)
	}
	return matchers
}

func sortedFindings(findings map[string]*filterFindings) []*filterFindings {
	out := make([]*filterFindings, 0, len(findings))
	for _, ff := range findings {
		out = append(out, ff)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].order < out[j].order })
	return out
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// mergeSorted returns the union of existing and additions, sorted and
// de-duplicated. Existing entries are preserved verbatim (they may be
// wildcards we don't want to rewrite).
// resolveRRs returns the RR types f would need to allow that none of its
// subfilters allows today, sorted.
//
// Unlike resolve there is no allowAllDomains short-circuit: allowing every
// domain says nothing about which record types may be asked for, so an
// allow-all filter can still refuse a question on its type.
func (ff *filterFindings) resolveRRs(f *egresseddie.FilterOptions) []string {
	if len(ff.rrTypes) == 0 {
		return nil
	}

	var allowed []string
	for _, sf := range subFilterOpts(f) {
		allowed = append(allowed, effectiveRRs(sf)...)
	}

	var needed []string
	for name := range ff.rrTypes {
		// Compare case-insensitively: checkConfig rejects an allowedRRs list
		// that names the same type twice, so proposing "SRV" alongside an
		// operator's "srv" would make the config fail to load.
		if slices.ContainsFunc(allowed, func(a string) bool { return strings.EqualFold(a, name) }) {
			continue
		}
		needed = append(needed, name)
	}
	sort.Strings(needed)

	return needed
}

// effectiveRRs returns the RR types sf allows, which is the default set when it
// names none of its own.
func effectiveRRs(sf *egresseddie.SubFilterOptions) []string {
	if len(sf.AllowedRRs) == 0 {
		return egresseddie.DefaultAllowedRRs()
	}

	return sf.AllowedRRs
}

// setRRs adds needed to sf's allowed RR types, spelling out the types Egress
// Eddie allows by default alongside them when sf names none: allowedRRs
// replaces the default set rather than extending it, so a list holding only the
// needed types would take A, AAAA and CNAME away. It returns the types that are
// new to the traffic, which is what gets flagged as added -- defaults written
// out for the above reason are not something the logs asked for.
func setRRs(sf *egresseddie.SubFilterOptions, needed []string) []string {
	if len(needed) == 0 {
		return nil
	}

	sf.AllowedRRs = mergeSorted(effectiveRRs(sf), needed)

	return needed
}

func mergeSorted(existing, additions []string) []string {
	if len(additions) == 0 {
		return existing
	}
	set := make(map[string]struct{}, len(existing)+len(additions))
	out := make([]string, 0, len(existing)+len(additions))
	for _, e := range existing {
		if _, ok := set[e]; !ok {
			set[e] = struct{}{}
			out = append(out, e)
		}
	}
	added := additions
	sort.Strings(added)
	for _, a := range added {
		if _, ok := set[a]; !ok {
			set[a] = struct{}{}
			out = append(out, a)
		}
	}
	return out
}

// removeNames returns names without any element of remove. A new slice is
// allocated so the caller's backing array, which may be shared with the
// existing config, is never written through.
func removeNames(names, remove []string) []string {
	if len(remove) == 0 {
		return names
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		if !slices.Contains(remove, n) {
			out = append(out, n)
		}
	}
	return out
}

// --- output ------------------------------------------------------------------

func writeHeader(w io.Writer, confPath string, stats logStats, newFilters, ambiguousFilters, emptyFilters, rrFilters []string) {
	fmt.Fprintln(w, "# Proposed Egress Eddie config generated by ee-configgen.")
	fmt.Fprintf(w, "# Derived from %d rejected log entries across %d filter(s).\n", stats.rejected, stats.filtersSeen)
	if confPath != "" {
		fmt.Fprintf(w, "# Built on top of existing config: %s\n", confPath)
	}
	fmt.Fprintln(w, "#")
	fmt.Fprintln(w, "# REVIEW BEFORE USE. Allowing a domain that was blocked is a policy")
	fmt.Fprintln(w, "# decision; this tool only reports what would have to be allowed for the")
	fmt.Fprintln(w, "# observed traffic to succeed. It does not judge whether it should be.")
	if len(newFilters) > 0 {
		fmt.Fprintln(w, "#")
		fmt.Fprintln(w, "# The following filters appeared only in the logs and were created new.")
		fmt.Fprintln(w, "# Their listenPort is set to 0, which is INVALID; set each to the port")
		fmt.Fprintln(w, "# that filter listens for DNS requests on before use:")
		for _, name := range newFilters {
			fmt.Fprintf(w, "#   - %q\n", name)
		}
	}
	if len(ambiguousFilters) > 0 {
		fmt.Fprintln(w, "#")
		fmt.Fprintln(w, "# The following filters have several subfilters, and the logs only name")
		fmt.Fprintln(w, "# the filter that rejected traffic, so nothing was proposed for them. See")
		fmt.Fprintln(w, "# the summary and add the names to the subfilter that should allow them:")
		for _, name := range ambiguousFilters {
			fmt.Fprintf(w, "#   - %q\n", name)
		}
	}
	if len(rrFilters) > 0 {
		fmt.Fprintln(w, "#")
		fmt.Fprintln(w, "# The following filters had traffic refused on its DNS record type, so")
		fmt.Fprintln(w, "# an allowedRRs list was proposed for them. Setting allowedRRs REPLACES")
		fmt.Fprintln(w, "# the types Egress Eddie allows by default, so those are written out")
		fmt.Fprintln(w, "# alongside the ones the traffic needed; only the latter are marked as")
		fmt.Fprintln(w, "# added. Record types that were never refused are not represented -- the")
		fmt.Fprintln(w, "# logs only show what was blocked -- so check the list against the")
		fmt.Fprintln(w, "# lookups each filter is expected to make:")
		for _, name := range rrFilters {
			fmt.Fprintf(w, "#   - %q\n", name)
		}
	}
	if len(emptyFilters) > 0 {
		fmt.Fprintln(w, "#")
		fmt.Fprintln(w, "# The following filters have no allowed domains, which Egress Eddie")
		fmt.Fprintln(w, "# REFUSES TO LOAD. Their traffic was only ever rejected on names from")
		fmt.Fprintln(w, "# answers, so the logs never showed what their questions were allowed")
		fmt.Fprintln(w, "# by; add that to each filter's allowedDomains before use:")
		for _, name := range emptyFilters {
			fmt.Fprintf(w, "#   - %q\n", name)
		}
	}
	fmt.Fprintln(w, "")
}

// arrayKeyRE matches an inline, single-line array assignment produced by the
// TOML encoder, e.g. `  allowedDomains = ["a", "b"]`, capturing the leading
// indent, the key, and the raw contents between the brackets.
var arrayKeyRE = regexp.MustCompile(`^(\s*)([A-Za-z0-9_]+) = \[(.*)\]\s*$`)

// prettifyArrays rewrites every inline, non-empty array assignment in the
// encoded TOML into a multi-line array with one element per line. BurntSushi
// emits arrays inline on a single line and offers no option to wrap them, so we
// expand them here for readability. The names ee-configgen added are moved into
// their own block at the end of the array (see renderArray), and allowedTargets
// elements additionally get a trailing "# from <parents>" comment naming the
// parent domain(s) each target was resolved under (targets already present in
// the input config have no recorded parents and are left un-commented).
// Trailing commas and element comments are both valid TOML, so the result still
// parses.
func prettifyArrays(tomlText string, proposals map[string]*proposal) string {
	lines := strings.Split(tomlText, "\n")
	out := make([]string, 0, len(lines))
	curFilter := ""
	inFilter := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		// only a filter's own table names it; the subfilter tables nested
		// under it have names of their own that must not be mistaken for it
		if strings.HasPrefix(trimmed, "[") {
			inFilter = trimmed == "[[filters]]"
		}
		if inFilter {
			if rest, ok := strings.CutPrefix(trimmed, "name = "); ok {
				if name, err := strconv.Unquote(rest); err == nil {
					curFilter = name
				}
			}
		}

		m := arrayKeyRE.FindStringSubmatch(line)
		if m == nil {
			out = append(out, line)
			continue
		}
		indent, key, inner := m[1], m[2], m[3]
		elements := arrayElements(inner)
		if len(elements) == 0 {
			// Empty or non-string array (nothing to wrap); leave it inline.
			out = append(out, line)
			continue
		}

		var added map[string]struct{}
		var comments map[string][]string
		if p := proposals[curFilter]; p != nil {
			switch key {
			case "allowedDomains":
				added = p.domains
			case "allowedTargets":
				added, comments = p.targets, p.parents
			case "allowedRRs":
				added, comments = p.rrs, p.parents
			}
		}
		out = append(out, renderArray(indent, key, elements, added, comments)...)
	}

	return strings.Join(out, "\n")
}

// arrayElements extracts each double-quoted element (quotes included) from the
// contents between an inline array's brackets. Every array the config encodes
// is an array of strings, so scanning for quoted spans is sufficient; a
// non-string array yields no elements and is left untouched by the caller.
func arrayElements(inner string) []string {
	var items []string
	for i := 0; i < len(inner); {
		if inner[i] != '"' {
			i++
			continue
		}
		start := i
		i++ // consume opening quote
		for i < len(inner) {
			if inner[i] == '\\' {
				i += 2
				continue
			}
			if inner[i] == '"' {
				i++ // consume closing quote
				break
			}
			i++
		}
		items = append(items, inner[start:i])
	}
	return items
}

// renderArray formats a multi-line array for key. Elements in added are moved
// below the ones that were already there, under a comment marking them as
// ee-configgen's, so an operator can see at a glance what the tool proposed.
// Each element whose unquoted value has an entry in comments gets a trailing
// "# from <parents>" comment.
func renderArray(indent, key string, elements []string, added map[string]struct{}, comments map[string][]string) []string {
	lines := make([]string, 0, len(elements)+4)
	lines = append(lines, indent+key+" = [")

	var addedLines []string
	for _, e := range elements {
		// an element that isn't a quoted string can't be one of ours; the
		// empty value an unquoting failure yields is in neither map
		v, _ := strconv.Unquote(e)
		elem := indent + "  " + e + ","
		if parents := comments[v]; len(parents) > 0 {
			elem += " # from " + strings.Join(parents, ", ")
		}
		if _, ok := added[v]; ok {
			addedLines = append(addedLines, elem)
			continue
		}
		lines = append(lines, elem)
	}

	if len(addedLines) > 0 {
		if len(lines) > 1 {
			lines = append(lines, "")
		}
		lines = append(lines, indent+"  # added by ee-configgen")
		lines = append(lines, addedLines...)
	}

	lines = append(lines, indent+"]")
	return lines
}

func writeSummary(w io.Writer, findings map[string]*filterFindings, stats logStats, emptyFilters []string) {
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "=== ee-configgen summary ===")
	fmt.Fprintf(w, "log lines read:        %d\n", stats.lines)
	fmt.Fprintf(w, "JSON lines parsed:     %d\n", stats.parsed)
	fmt.Fprintf(w, "unparseable lines:     %d\n", stats.skippedLines)
	fmt.Fprintf(w, "rejected entries:      %d\n", stats.rejected)
	fmt.Fprintf(w, "filters with activity: %d\n", stats.filtersSeen)
	if len(emptyFilters) > 0 {
		fmt.Fprintf(w, "\nfilters left with no allowed domains, which Egress Eddie will not load:\n")
		for _, name := range emptyFilters {
			fmt.Fprintf(w, "    %s\n", name)
		}
	}

	for _, ff := range sortedFindings(findings) {
		var domains, targets []*candidate
		for _, c := range ff.candidates {
			if c.isTarget() {
				targets = append(targets, c)
			} else {
				domains = append(domains, c)
			}
		}
		sortCandidates(domains)
		sortCandidates(targets)

		fmt.Fprintf(w, "\nfilter %q:\n", ff.name)
		if len(domains) > 0 {
			fmt.Fprintf(w, "  domains to allow (%d):\n", len(domains))
			for _, c := range domains {
				fmt.Fprintf(w, "    %s  (blocked %d time(s))\n", c.name, c.count)
				fmt.Fprintf(w, "        sources: %s\n", formatSources(c.sources))
			}
		}
		if len(targets) > 0 {
			fmt.Fprintf(w, "  targets to allow (%d):\n", len(targets))
			for _, c := range targets {
				fmt.Fprintf(w, "    %s  (blocked %d time(s))\n", c.name, c.count)
				if parents := sortedKeys(c.parents); len(parents) > 0 {
					fmt.Fprintf(w, "        parent domain(s): %s\n", strings.Join(parents, ", "))
				}
				fmt.Fprintf(w, "        sources: %s\n", formatSources(c.sources))
			}
		}
		if len(ff.rrTypes) > 0 {
			fmt.Fprintf(w, "  RR types to allow (%d):\n", len(ff.rrTypes))
			for _, c := range sortedRRTypes(ff.rrTypes) {
				fmt.Fprintf(w, "    %s  (blocked %d time(s))\n", c.name, c.count)
				if parents := sortedKeys(c.parents); len(parents) > 0 {
					fmt.Fprintf(w, "        question domain(s): %s\n", strings.Join(parents, ", "))
				}
				fmt.Fprintf(w, "        sources: %s\n", formatSources(c.sources))
			}
		}
		if len(ff.notes) > 0 {
			fmt.Fprintf(w, "  needs manual attention (%d):\n", len(ff.notes))
			for _, n := range sortedNotes(ff.notes) {
				fmt.Fprintf(w, "    %s  (blocked %d time(s))\n", n.text, n.count)
				fmt.Fprintf(w, "        sources: %s\n", formatSources(n.sources))
			}
		}
	}
}

// formatSources renders a per-client hit breakdown like
// "10.78.60.242 (x5), 10.78.60.243 (x2)", most hits first. It returns
// "unknown" if no source IP was ever recorded (e.g. older logs without the
// "conn.src" field).
func formatSources(sources map[string]int) string {
	if len(sources) == 0 {
		return "unknown"
	}
	ips := make([]string, 0, len(sources))
	for ip := range sources {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool {
		if sources[ips[i]] != sources[ips[j]] {
			return sources[ips[i]] > sources[ips[j]]
		}
		return ips[i] < ips[j]
	})
	parts := make([]string, len(ips))
	for i, ip := range ips {
		parts[i] = fmt.Sprintf("%s (x%d)", ip, sources[ip])
	}
	return strings.Join(parts, ", ")
}

func sortCandidates(cs []*candidate) {
	sort.Slice(cs, func(i, j int) bool { return cs[i].name < cs[j].name })
}

// sortedRRTypes orders RR type candidates the way sortedNotes orders notes:
// most often blocked first, then by name.
func sortedRRTypes(m map[string]*rrCandidate) []*rrCandidate {
	out := make([]*rrCandidate, 0, len(m))
	for _, c := range m {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].count != out[j].count {
			return out[i].count > out[j].count
		}
		return out[i].name < out[j].name
	})
	return out
}

func sortedNotes(m map[string]*note) []*note {
	out := make([]*note, 0, len(m))
	for _, n := range m {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].count != out[j].count {
			return out[i].count > out[j].count
		}
		return out[i].text < out[j].text
	})
	return out
}
