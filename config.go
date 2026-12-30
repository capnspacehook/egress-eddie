package egresseddie

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"codeberg.org/miekg/dns"
	"github.com/BurntSushi/toml"
	"github.com/capnspacehook/glob"
	"github.com/capnspacehook/glob/syntax/lexer"
	"go.uber.org/zap"

	"github.com/capnspacehook/egress-eddie/resolve"
)

const (
	globTokens = `*?[]{}\`

	defaultUpstreamRequests uint = 8192
	defaultInFlightRequests uint = 256
	defaultTCPConns         uint = 32

	defaultMinTTL = 30 * time.Second
	defaultMaxTTL = 24 * time.Hour

	// the kernel checks 128 - 1, and nftables appends a null byte
	NF_LOG_PREFIXLEN = 128 - 2
)

var (
	defaultAllowedRRTypes = []uint16{
		dns.TypeA,
		dns.TypeAAAA,
		dns.TypeCNAME,
	}
	possibleRRTypes = slices.Concat(defaultAllowedRRTypes, []uint16{
		dns.TypeSRV,
		dns.TypeHTTPS,
		dns.TypeSVCB,
		dns.TypeNS,
		dns.TypeSOA,
		dns.TypeMX,
		dns.TypeTXT,
	})

	errUnknownRRType     = errors.New("is invalid")
	errUnsupportedRRType = errors.New("is not supported")
)

func lookupRR(name string) (uint16, error) {
	rrType, ok := dns.StringToType[strings.ToUpper(name)]
	if !ok {
		return 0, errUnknownRRType
	}
	if !slices.Contains(possibleRRTypes, rrType) {
		return 0, errUnsupportedRRType
	}

	return rrType, nil
}

func SupportedRR(name string) (string, bool) {
	rrType, err := lookupRR(name)
	if err != nil {
		return "", false
	}

	return dns.TypeToString[rrType], true
}

func DefaultAllowedRRs() []string {
	names := make([]string, len(defaultAllowedRRTypes))
	for i, rrType := range defaultAllowedRRTypes {
		names[i] = dns.TypeToString[rrType]
	}

	return names
}

type Config struct {
	// TableName is the name of the nftables table to search for or
	// create sets in.
	TableName string `toml:"tableName,omitempty"`
	// ResolverIP is the IP address of the upstream DNS resolver to
	// use. If unset, the system resolver(s) is used.
	ResolverIP string `toml:"resolverIP,omitempty"`
	// ResolveWithDoT enable DNS over TLS (DoT) for upstream DNS requests.
	ResolveWithDoT bool `toml:"resolveWithDoT,omitempty"`
	// ResolveWithDoH enable DNS over HTTPS (DoH) for upstream DNS
	// requests.
	ResolveWithDoH bool `toml:"resolveWithDoH,omitempty"`
	// DoHURL is the URL of the DoH server to use. It must be set when
	// ResolveWithDoH is true and must not contain a path.
	DoHURL string `toml:"dohURL,omitempty"`
	// TLSServerName is used to verify hostnames on returned TLS
	// certificates when using DoT or DoH. It is not required but is
	// strongly recommended as it allows for stronger authentication of
	// the upstream resolver.
	TLSServerName string `toml:"tlsServerName,omitempty"`

	// MaxUpstreamRequests is the maximum number of forwarded requests
	// to upstream resolvers that can be in-flight at once. If DoT or
	// DoH is enabled this is the maximum number of requests handled
	// both by the UDP and TCP servers. Otherwise this the maximum for
	// the respective server; the UDP and TCP servers will have independent
	// limits.
	//
	// If this unset, the default is used. If it is set to 0 a limit
	// won't be set.
	MaxUpstreamRequests *uint `toml:"maxUpstreamRequests,omitempty"`

	Options `toml:"global,omitempty"`

	Filters []FilterOptions `toml:"filters,omitempty"`

	// sender allows the DNS client used to send requests to upstream
	// to be overridden, used by tests to mock sending and receiving.
	sender resolve.DNSSender
	// enforcerCreator returns an enforcer that can allow IPs for a
	// limited time; it can be overridden to allow tests to mock
	// nftables sets.
	enforcerCreator EnforcerCreator
}

type EnforcerCreator func(name string, logger *zap.Logger) Enforcer

type Options struct {
	// MaxInFlightRequests is the maximum number of forwarded requests
	// to upstream resolvers that can be in-flight at once.
	//
	// If this unset, the default is used. If it is set to 0 a limit
	// won't be set.
	MaxInFlightRequests *uint `toml:"maxInFlightRequests,omitempty"`
	// MaxTCPConnections is the maximum number of TCP connections that
	// can be open at once.
	//
	// If this unset, the default is used. If it is set to 0 a limit
	// won't be set.
	MaxTCPConnections *uint `toml:"maxTCPConnections,omitempty"`

	// MinTTL is the minimum TTL to allow for responses from upstream.
	MinTTL *time.Duration `toml:"minTTL,omitempty"`
	// MaxTTL is the maximum TTL to allow for responses from upstream.
	MaxTTL *time.Duration `toml:"maxTTL,omitempty"`
	// DisallowedAction is the action to be taken when a request from
	// a client or response from upstream is disallowed. The possible
	// actions are:
	// - drop: drop the request
	// - refusedRcode: return a response with a REFUSED rcode
	// - nxdomainRcode: return a response with a NXDOMAIN rcode
	//
	// If this is unset, the default is to drop.
	DisallowedAction string `toml:"disallowedAction,omitempty"`

	// TODO: move to subfilters
	// AllowedAnswerCIDRs is a list of IPv4/IPv6 CIDRs that are allowed
	// to be in A/AAAA answers.
	AllowedAnswerCIDRs []netip.Prefix `toml:"allowedAnswerCIDRs,omitempty"`
	// DisallowedAnswerCIDRs is a list of IPv4/IPv6 CIDRs that are not
	// allowed to be in A/AAAA answers.
	DisallowedAnswerCIDRs []netip.Prefix `toml:"disallowedAnswerCIDRs,omitempty"`
}

type FilterOptions struct {
	Name       string `toml:"name,omitempty"`
	ListenPort uint16 `toml:"listenPort,omitempty"`

	Options

	SubFilterOptions

	SubFilters []SubFilterOptions `toml:"subFilters,omitempty"`

	action     disallowedAction
	minTTLSecs uint32
	maxTTLSecs uint32
}

type SubFilterOptions struct {
	Name string `toml:"name,omitempty"`

	// AllowAllDomains allows all domains and targets and adds all IPs
	// in A and AAAA answers to the appropriate nftables sets. This can
	// be useful when a service or daemon you want to filter needs to
	// connect to arbitrary domains, but still shouldn't be allowed to
	// connect to arbitrary IPs without resolving them first, and you
	// also want to use Egress Eddie's DNS validation and stripping.
	AllowAllDomains bool `toml:"allowAllDomains,omitempty"`
	// AllowedDomains is a list of domains that are allowed to be in
	// requests and upstream responses.
	AllowedDomains []string `toml:"allowedDomains,omitempty"`
	// AllowedTargets is a list of targets that are allowed to be in
	// requests and upstream responses. "Targets" in this context are
	// what is in CNAME/SRV/HTTPS/SVCB answers.
	AllowedTargets []string `toml:"allowedTargets,omitempty"`
	// AllowedRRs is a list of DNS resource record types that are
	// allowed to be in requests and upstream responses.
	AllowedRRs []string `toml:"allowedRRs,omitempty"`

	allowedDomainMatchers []glob.Glob
	allowedTargetMatchers []glob.Glob
	allowedRRTypes        []uint16
}

type disallowedAction uint8

const (
	drop disallowedAction = iota
	refuseRcode
	nxdomainRcode
)

func (c *Config) SetSender(sender resolve.DNSSender) {
	c.sender = sender
}

func (c *Config) SetEnforcer(createEnforcer EnforcerCreator) {
	c.enforcerCreator = createEnforcer
}

func (c *Config) String() string {
	cb, err := toml.Marshal(c)
	if err != nil {
		return "<error marshaling config: " + err.Error() + ">"
	}
	return string(cb)
}

func (o *Options) setGlobalDefaults(global Options) {
	if o.MaxInFlightRequests == nil {
		o.MaxInFlightRequests = global.MaxInFlightRequests
	}
	if o.MaxTCPConnections == nil {
		o.MaxTCPConnections = global.MaxTCPConnections
	}
	if o.MinTTL == nil {
		o.MinTTL = global.MinTTL
	}
	if o.MaxTTL == nil {
		o.MaxTTL = global.MaxTTL
	}
	if o.DisallowedAction == "" {
		o.DisallowedAction = global.DisallowedAction
	}
	if len(o.AllowedAnswerCIDRs) == 0 {
		o.AllowedAnswerCIDRs = global.AllowedAnswerCIDRs
	}
	if len(o.DisallowedAnswerCIDRs) == 0 {
		o.DisallowedAnswerCIDRs = global.DisallowedAnswerCIDRs
	}
}

func ParseConfig(confPath string) (*Config, error) {
	data, err := os.ReadFile(confPath)
	if err != nil {
		return nil, err
	}

	return ParseConfigBytes(data)
}

func ParseConfigBytes(cb []byte) (*Config, error) {
	var config Config

	md, err := toml.Decode(string(cb), &config)
	if err != nil {
		return nil, err
	}
	if undec := md.Undecoded(); len(undec) > 0 {
		var sb strings.Builder
		sb.WriteString("unknown keys ")
		for i, key := range undec {
			sb.WriteString(strconv.Quote(key.String()))
			if i != len(undec)-1 {
				sb.WriteString(", ")
			}
		}

		return nil, errors.New(sb.String())
	}

	if err := checkConfig(&config); err != nil {
		return nil, err
	}

	return &config, nil
}

func checkConfig(config *Config) error {
	// check global options
	if len(config.Filters) == 0 {
		return errors.New("at least one filter must be specified")
	}

	if config.TableName == "" {
		return errors.New(`"tableName" must be set`)
	}

	if config.ResolveWithDoT && config.ResolveWithDoH {
		return errors.New(`"resolveWithDoT" and "resolveWithDoH" are mutually exclusive`)
	}
	if !config.ResolveWithDoT && !config.ResolveWithDoH {
		if config.DoHURL != "" {
			return errors.New(`"dohURL" must only be set when "resolveWithDoH" is true`)
		} else if config.TLSServerName != "" {
			return errors.New(`"resolveWithDoT" or "resolveWithDoH" must be set when "tlsServerName" is set`)
		}
	} else if config.ResolveWithDoT {
		if config.ResolverIP == "" {
			return errors.New(`"resolverIP" must be set when "resolveWithDoT" is true`)
		}
		if config.DoHURL != "" {
			return errors.New(`"dohURL" must only be set when "resolveWithDoH" is true`)
		}
	} else if config.ResolveWithDoH {
		if config.ResolverIP != "" {
			return errors.New(`"resolverIP" must not be set when "resolveWithDoH" is true`)
		}

		if config.DoHURL == "" {
			return errors.New(`"dohURL" must be set when "resolveWithDoH" is true`)
		}
		dohURL, err := url.Parse(config.DoHURL)
		if err != nil {
			return fmt.Errorf("parsing DoH URL %q: %w", config.DoHURL, err)
		}
		if dohURL.Scheme != "https" {
			return fmt.Errorf(`DoH URL %q does not use scheme "https"`, config.DoHURL)
		}
		if dohURL.Host == "" {
			return fmt.Errorf(`DoH URL %q does not have a host`, config.DoHURL)
		}
		if _, err := netip.ParseAddr(dohURL.Hostname()); err != nil {
			return fmt.Errorf(`DoH URL %q must have a valid IP address as the hostname`, config.DoHURL)
		}
		if dohURL.Path != "" {
			return fmt.Errorf(`DoH URL %q has a path`, config.DoHURL)
		}
	}

	if config.ResolverIP != "" {
		if _, err := netip.ParseAddr(config.ResolverIP); err != nil {
			return fmt.Errorf(`parsing "resolverIP" %q: %w`, config.ResolverIP, err)
		}
	}

	if config.MaxUpstreamRequests == nil {
		config.MaxUpstreamRequests = new(defaultUpstreamRequests)
	}

	if err := checkOptions(&config.Options); err != nil {
		return fmt.Errorf(`global: %w`, err)
	}

	var (
		filterNames = make(map[string]int, len(config.Filters))
		filterPorts = make(map[uint16]string)
		setNames    = make(map[string]string, len(config.Filters))
	)

	// check individual filter options
	for i, filterOpt := range config.Filters {
		if filterOpt.Name == "" {
			return fmt.Errorf(`filter #%d: "name" must be set`, i)
		}
		if idx, ok := filterNames[filterOpt.Name]; ok {
			return fmt.Errorf(`filter #%d: filter name %q is already used by filter #%d`, i, filterOpt.Name, idx)
		}

		if filterOpt.ListenPort == 0 {
			return fmt.Errorf(`filter %q: "listenPort" must be set`, filterOpt.Name)
		}
		if name, ok := filterPorts[filterOpt.ListenPort]; ok {
			return fmt.Errorf(`filter %q: "listenPort" %d is already used by filter %q`, filterOpt.Name, filterOpt.ListenPort, name)
		}

		filterOpt.Options.setGlobalDefaults(config.Options)
		if err := checkOptions(&filterOpt.Options); err != nil {
			return fmt.Errorf(`filter %q: %w`, filterOpt.Name, err)
		}

		filterOpt.minTTLSecs = uint32(*filterOpt.MinTTL / time.Second)
		filterOpt.maxTTLSecs = uint32(*filterOpt.MaxTTL / time.Second)

		if filterOpt.DisallowedAction != "" {
			switch strings.ToLower(filterOpt.DisallowedAction) {
			case "drop":
				filterOpt.action = drop
			case "refusedrcode":
				filterOpt.action = refuseRcode
			case "nxdomainrcode":
				filterOpt.action = nxdomainRcode
			default:
				panic("internal error: invalid disallowed action")
			}
		}

		// treat an embedded sub filter as a single sub filter
		if len(filterOpt.SubFilters) == 0 {
			filterOpt.SubFilters = []SubFilterOptions{filterOpt.SubFilterOptions}
			filterOpt.SubFilterOptions = SubFilterOptions{}
		} else if len(filterOpt.SubFilters) > 64 {
			return fmt.Errorf(`filter %q: too many subfilters, maximum is 64`, filterOpt.Name)
		} else {
			defaultSF := filterOpt.SubFilterOptions
			if defaultSF.Name != "" || defaultSF.AllowAllDomains || len(defaultSF.AllowedDomains) > 0 || len(defaultSF.AllowedTargets) > 0 {
				return fmt.Errorf(`filter %q: filter options must not be set when subfilters are specified`, filterOpt.Name)
			}
		}

		subFilterNames := make(map[string]int, len(filterOpt.SubFilters))
		for j, subFilterOpt := range filterOpt.SubFilters {
			// allow the implicit subfilter to have no name, it will
			// inherit the name of the parent filter
			if len(filterOpt.SubFilters) > 1 {
				if subFilterOpt.Name == "" {
					return fmt.Errorf(`filter "%s.#%d": "name" must be set`, filterOpt.Name, j)
				}
				if idx, ok := subFilterNames[subFilterOpt.Name]; ok {
					return fmt.Errorf(`filter %q: subfilter name %q is already used by subfilter "%s.#%d"`, filterOpt.Name, subFilterOpt.Name, filterOpt.Name, idx)
				}
			}
			setName := createSetName(filterOpt.Name, subFilterOpt.Name)
			if len(setName)+logPrefixLen > NF_LOG_PREFIXLEN {
				return fmt.Errorf(`filter %q: combined set name %q is too long, max length is %d`, filterOpt.Name, setName, NF_LOG_PREFIXLEN-logPrefixLen)
			}
			if fName, ok := setNames[setName]; ok {
				return fmt.Errorf(`filter %q: set name %q is already in use by filter %q`, filterOpt.Name, setName, fName)
			}

			if len(subFilterOpt.AllowedDomains) == 0 && !subFilterOpt.AllowAllDomains {
				return fmt.Errorf(`filter %q: "allowedDomains" must not be empty`, setName)
			}
			if len(subFilterOpt.AllowedDomains) > 0 && subFilterOpt.AllowAllDomains {
				return fmt.Errorf(`filter %q: "allowedDomains" must be empty when "allowAllDomains" is true`, setName)
			}

			subFilterOpt.allowedDomainMatchers = make([]glob.Glob, len(subFilterOpt.AllowedDomains))
			for k, name := range subFilterOpt.AllowedDomains {
				isPattern := strings.ContainsAny(name, globTokens)
				if !isPattern {
					if err := validLowerDomainName(name); err != nil {
						return fmt.Errorf("filter %q: allowed domain name %q is invalid: domain name %w", setName, name, err)
					}
				}

				g, err := createDomainMatcher(name)
				if err != nil {
					return fmt.Errorf("filter %q: compiling allowed domain name pattern %q: %w", setName, name, err)
				}
				subFilterOpt.allowedDomainMatchers[k] = g

				if containsAfter(subFilterOpt.AllowedDomains, name, k) {
					return fmt.Errorf("filter %q: allowed domain name %q is specified more than once", setName, name)
				}
			}

			subFilterOpt.allowedTargetMatchers = make([]glob.Glob, len(subFilterOpt.AllowedTargets))
			for k, name := range subFilterOpt.AllowedTargets {
				isPattern := strings.ContainsAny(name, globTokens)
				if !isPattern {
					if err := validLowerDomainName(name); err != nil {
						return fmt.Errorf("filter %q: allowed target name %q is invalid: domain name %w", setName, name, err)
					}
				}

				g, err := createDomainMatcher(name)
				if err != nil {
					return fmt.Errorf("filter %q: compiling allowed target name pattern %q: %w", setName, name, err)
				}
				subFilterOpt.allowedTargetMatchers[k] = g

				if slices.Contains(subFilterOpt.AllowedDomains, name) {
					return fmt.Errorf("filter %q: allowed target name %q is specified as an allowed domain name as well", setName, name)
				}
				if containsAfter(subFilterOpt.AllowedTargets, name, k) {
					return fmt.Errorf("filter %q: allowed target name %q is specified more than once", setName, name)
				}
			}

			if len(subFilterOpt.AllowedRRs) == 0 {
				subFilterOpt.allowedRRTypes = defaultAllowedRRTypes
			} else {
				subFilterOpt.allowedRRTypes = make([]uint16, len(subFilterOpt.AllowedRRs))
				for k, rrName := range subFilterOpt.AllowedRRs {
					rrType, err := lookupRR(rrName)
					if err != nil {
						return fmt.Errorf("filter %q: allowed RR type %q %w", setName, rrName, err)
					}

					if slices.Contains(subFilterOpt.allowedRRTypes[:k], rrType) {
						return fmt.Errorf("filter %q: allowed RR type %q is specified more than once", setName, rrName)
					}

					subFilterOpt.allowedRRTypes[k] = rrType
				}
			}

			subFilterNames[subFilterOpt.Name] = j
			setNames[setName] = filterOpt.Name
			filterOpt.SubFilters[j] = subFilterOpt
		}

		filterNames[filterOpt.Name] = i
		filterPorts[filterOpt.ListenPort] = filterOpt.Name
		config.Filters[i] = filterOpt
	}

	return nil
}

func checkOptions(opts *Options) error {
	if opts.MaxInFlightRequests == nil {
		opts.MaxInFlightRequests = new(defaultInFlightRequests)
	}
	if opts.MaxTCPConnections == nil {
		opts.MaxTCPConnections = new(defaultTCPConns)
	}

	if opts.MinTTL == nil || *opts.MinTTL == 0 {
		opts.MinTTL = new(defaultMinTTL)
	} else {
		if *opts.MinTTL < 0 {
			return errors.New(`"minTTL" must be a positive duration`)
		}
		if *opts.MinTTL < time.Second {
			return errors.New(`"minTTL" must be at least 1 second`)
		}
	}
	if opts.MaxTTL == nil || *opts.MaxTTL == 0 {
		opts.MaxTTL = new(defaultMaxTTL)
	} else {
		if *opts.MaxTTL < 0 {
			return errors.New(`"maxTTL" must be a positive duration`)
		}
		if *opts.MaxTTL < time.Second {
			return errors.New(`"maxTTL" must be at least 1 second`)
		}
	}
	if *opts.MinTTL > *opts.MaxTTL {
		return errors.New(`"minTTL" must be less than or equal to "maxTTL"`)
	}

	if opts.DisallowedAction != "" {
		switch strings.ToLower(opts.DisallowedAction) {
		case "drop":
		case "refusedrcode":
		case "nxdomainrcode":
		default:
			return errors.New(`valid values for "disallowedAction" are "drop", "refusedRcode", or "nxdomainRcode"`)
		}
	}

	for j, cidr := range opts.AllowedAnswerCIDRs {
		if containsAfter(opts.AllowedAnswerCIDRs, cidr, j) {
			return fmt.Errorf("allowed answer CIDR %s is specified more than once", cidr)
		}
	}
	for j, cidr := range opts.DisallowedAnswerCIDRs {
		for _, allowedCIDR := range opts.AllowedAnswerCIDRs {
			if allowedCIDR == cidr {
				return fmt.Errorf("allowed and disallowed answer CIDRs %s are the same", cidr)
			}
			if allowedCIDR.Contains(cidr.Addr()) {
				return fmt.Errorf("disallowed answer CIDR %s overlaps with allowed answer CIDR %s", cidr, allowedCIDR)
			}
		}

		if containsAfter(opts.DisallowedAnswerCIDRs, cidr, j) {
			return fmt.Errorf("disallowed answer CIDR %s is specified more than once", cidr)
		}
	}

	return nil
}

func createSetName(filterName, subFilterName string) string {
	if subFilterName == "" {
		return filterName
	}
	return filterName + "." + subFilterName
}

func createDomainMatcher(name string) (glob.Glob, error) {
	// enforce that the pattern contains no uppercase characters to make
	// domain matching case-insensitive later and to prevent surprising
	// behavior if instead the pattern was silently lowercased instead
	if err := checkPattern(name); err != nil {
		return nil, err
	}

	return glob.Compile(name, '.')
}

func checkPattern(pattern string) error {
	if pattern == "" {
		return errors.New("pattern is empty")
	}
	if pattern[len(pattern)-1] == '.' {
		return errors.New("pattern ends with a dot; fully qualified domain names are never given to glob matchers so this pattern will never match anything")
	}

	l := lexer.NewLexer(pattern)
	for {
		token := l.Next()
		switch token.Type {
		case lexer.EOF:
			return nil
		case lexer.Error:
			return errors.New(token.Raw)
		case lexer.RangeLow:
			fallthrough
		case lexer.RangeHigh:
			fallthrough
		case lexer.Text:
			for _, r := range token.Raw {
				if r >= 'A' && r <= 'Z' {
					return fmt.Errorf("pattern contains uppercase character %c, only lowercase characters are allowed in patterns to allow for case-insensitive matching", r)
				}
				// TODO: only allow underscores as the first character
				// of a label
				if !validDomainRune(r) && r != '_' {
					return fmt.Errorf("pattern contains illegal character %c", r)
				}
			}
		default:
			// ignore other token types
		}
	}
}

// checkPattern will return an error if any uppercase characters are
// found but this allows us to have less confusing error messages
// without mentioning a pattern
func validLowerDomainName(dn string) error {
	if err := ValidDomainName(dn); err != nil {
		return err
	}

	if dn[len(dn)-1] == '.' {
		return errors.New("domain name ends with a dot; fully qualified domain names are not allowed")
	}
	if strings.ToLower(dn) != dn {
		return errors.New("contains uppercase characters, only lowercase characters are allowed in patterns to allow for case-insensitive matching")
	}

	return nil
}

func containsAfter[T comparable](s []T, v T, i int) bool {
	if i == len(s)-1 {
		return false
	}
	return slices.Contains(s[i+1:], v)
}
