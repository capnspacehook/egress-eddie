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

	"github.com/BurntSushi/toml"
	"github.com/capnspacehook/glob"
	"github.com/capnspacehook/glob/syntax/lexer"

	"github.com/capnspacehook/egress-eddie/resolve"
)

const (
	globTokens = `*?[]{}\`

	defaultUpstreamRequests uint = 8192
	defaultInFlightRequests uint = 256
	defaultTCPConns         uint = 32

	defaultMinTTL = 30 * time.Second
	defaultMaxTTL = 24 * time.Hour
)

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

	Filters []FilterOptions `toml:"filters,omitempty"`

	sender resolve.DNSSender
}

type FilterOptions struct {
	Name       string `toml:"name,omitempty"`
	ListenPort uint16 `toml:"listenPort,omitempty"`

	// AllowAllDomains allows all domains and targets and adds all IPs
	// in A and AAAA answers to the appropriate nftables sets. This can
	// be useful when a service or daemon you want to filter needs to
	// connect to arbitrary domains, but still shouldn't be allowed to
	// connect to arbitrary IPs without resolving them first, and you
	// also want to use Egress Eddie's DNS validation and stripping.
	AllowAllDomains bool `toml:"allowAllDomains,omitempty"`
	// MinTTL is the minimum TTL to allow for responses from upstream.
	MinTTL *time.Duration `toml:"minTTL,omitempty"`
	// MaxTTL is the maximum TTL to allow for responses from upstream.
	MaxTTL *time.Duration `toml:"maxTTL,omitempty"`
	// DisallowedAction is the action to be taken when a request from
	// a client or response from upstream is disallowed. The possible
	// actions are:
	// - drop: drop the request
	// - refuseRcode: return a response with a REFUSED rcode
	// - nxdomainRcode: return a response with a NXDOMAIN rcode
	//
	// If this is unset, the default is to drop.
	DisallowedAction string `toml:"disallowedAction,omitempty"`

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

	// AllowedDomains is a list of domains that are allowed to be in
	// requests and upstream responses.
	AllowedDomains []string `toml:"allowedDomains,omitempty"`
	// AllowedTargets is a list of targets that are allowed to be in
	// requests and upstream responses. "Targets" in this context are
	// what is in CNAME/SRV/HTTPS/SVCB answers.
	AllowedTargets []string `toml:"allowedTargets,omitempty"`

	// AllowedAnswerCIDRs is a list of IPv4/IPv6 CIDRs that are allowed
	// to be in A/AAAA answers.
	AllowedAnswerCIDRs []netip.Prefix `toml:"allowedAnswerCIDRs,omitempty"`
	// DisallowedAnswerCIDRs is a list of IPv4/IPv6 CIDRs that are not
	// allowed to be in A/AAAA answers.
	DisallowedAnswerCIDRs []netip.Prefix `toml:"disallowedAnswerCIDRs,omitempty"`

	// TODO: move these to another struct that embeds FilterOptions?
	minTTLSecs uint32
	maxTTLSecs uint32
	action     disallowedAction

	allowedDomainMatchers []glob.Glob
	allowedTargetMatchers []glob.Glob
}

type disallowedAction uint8

const (
	drop disallowedAction = iota
	refuseRcode
	nxdomainRcode
)

func ParseConfig(confPath string) (*Config, error) {
	data, err := os.ReadFile(confPath)
	if err != nil {
		return nil, err
	}

	return parseConfigBytes(data)
}

func parseConfigBytes(cb []byte) (*Config, error) {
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

	var (
		filterNames  = make(map[string]int)
		filterQueues = make(map[uint16]string)
	)

	// check individual filter options
	for i, filterOpt := range config.Filters {
		if filterOpt.Name == "" {
			return fmt.Errorf(`filter #%d: "name" must be set`, i)
		}

		if filterOpt.ListenPort == 0 {
			return fmt.Errorf(`filter %q: "listenPort" must be set`, filterOpt.Name)
		}
		if filterOpt.MaxInFlightRequests == nil {
			config.Filters[i].MaxInFlightRequests = new(defaultInFlightRequests)
		}
		if filterOpt.MaxTCPConnections == nil {
			config.Filters[i].MaxTCPConnections = new(defaultTCPConns)
		}

		if len(filterOpt.AllowedDomains) == 0 && !filterOpt.AllowAllDomains {
			return fmt.Errorf(`filter %q: "allowedDomains" must not be empty`, filterOpt.Name)
		}
		if len(filterOpt.AllowedDomains) > 0 && filterOpt.AllowAllDomains {
			return fmt.Errorf(`filter %q: "allowedDomains" must be empty when "allowAllDomains" is true`, filterOpt.Name)
		}

		if filterOpt.MinTTL == nil || *filterOpt.MinTTL == 0 {
			config.Filters[i].MinTTL = new(defaultMinTTL)
		} else {
			if *filterOpt.MinTTL < 0 {
				return fmt.Errorf(`filter %q: "minTTL" must be a positive duration`, filterOpt.Name)
			}
			if *filterOpt.MinTTL < time.Second {
				return fmt.Errorf(`filter %q: "minTTL" must be at least 1 second`, filterOpt.Name)
			}
		}
		if filterOpt.MaxTTL == nil || *filterOpt.MaxTTL == 0 {
			config.Filters[i].MaxTTL = new(defaultMaxTTL)
		} else {
			if *filterOpt.MaxTTL < 0 {
				return fmt.Errorf(`filter %q: "maxTTL" must be a positive duration`, filterOpt.Name)
			}
			if *filterOpt.MaxTTL < time.Second {
				return fmt.Errorf(`filter %q: "maxTTL" must be at least 1 second`, filterOpt.Name)
			}
		}
		if *config.Filters[i].MinTTL > *config.Filters[i].MaxTTL {
			return fmt.Errorf(`filter %q: "minTTL" must be less than or equal to "maxTTL"`, filterOpt.Name)
		}

		config.Filters[i].minTTLSecs = uint32(*config.Filters[i].MinTTL / time.Second)
		config.Filters[i].maxTTLSecs = uint32(*config.Filters[i].MaxTTL / time.Second)

		if filterOpt.DisallowedAction != "" {
			switch strings.ToLower(filterOpt.DisallowedAction) {
			case "drop":
				config.Filters[i].action = drop
			case "refusedrcode":
				config.Filters[i].action = refuseRcode
			case "nxdomainrcode":
				config.Filters[i].action = nxdomainRcode
			default:
				return fmt.Errorf(`filter %q: valid values for "disallowedAction" are "drop", "refusedRcode", or "nxdomainRcode"`, filterOpt.Name)
			}
		}

		for j, name := range filterOpt.AllowedDomains {
			isPattern := strings.ContainsAny(name, globTokens)
			if !isPattern {
				if err := validLowerDomainName(name); err != nil {
					return fmt.Errorf("filter %q: allowed domain name %q is invalid: domain name %w", filterOpt.Name, name, err)
				}
			}

			g, err := createDomainMatcher(name)
			if err != nil {
				return fmt.Errorf("filter %q: compiling allowed domain name pattern %q: %w", filterOpt.Name, name, err)
			}
			config.Filters[i].allowedDomainMatchers = append(config.Filters[i].allowedDomainMatchers, g)

			if containsAfter(filterOpt.AllowedDomains, name, j) {
				return fmt.Errorf("filter %q: allowed domain name %q is specified more than once", filterOpt.Name, name)
			}
		}

		for j, name := range filterOpt.AllowedTargets {
			isPattern := strings.ContainsAny(name, globTokens)
			if !isPattern {
				if err := validLowerDomainName(name); err != nil {
					return fmt.Errorf("filter %q: allowed target name %q is invalid: domain name %w", filterOpt.Name, name, err)
				}
			}

			g, err := createDomainMatcher(name)
			if err != nil {
				return fmt.Errorf("filter %q: compiling allowed target name pattern %q: %w", filterOpt.Name, name, err)
			}
			config.Filters[i].allowedTargetMatchers = append(config.Filters[i].allowedTargetMatchers, g)

			if slices.Contains(filterOpt.AllowedDomains, name) {
				return fmt.Errorf("filter %q: allowed target name %q is specified as an allowed domain name as well", filterOpt.Name, name)
			}
			if containsAfter(filterOpt.AllowedTargets, name, j) {
				return fmt.Errorf("filter %q: allowed target name %q is specified more than once", filterOpt.Name, name)
			}
		}

		for j, cidr := range filterOpt.AllowedAnswerCIDRs {
			if containsAfter(filterOpt.AllowedAnswerCIDRs, cidr, j) {
				return fmt.Errorf("filter %q: allowed answer CIDR %s is specified more than once", filterOpt.Name, cidr)
			}
		}
		for j, cidr := range filterOpt.DisallowedAnswerCIDRs {
			for _, allowedCIDR := range filterOpt.AllowedAnswerCIDRs {
				if allowedCIDR == cidr {
					return fmt.Errorf("filter %q: allowed and disallowed answer CIDRs %s are the same", filterOpt.Name, cidr)
				}
				if allowedCIDR.Contains(cidr.Addr()) {
					return fmt.Errorf("filter %q: disallowed answer CIDR %s overlaps with allowed answer CIDR %s", filterOpt.Name, cidr, allowedCIDR)
				}
			}

			if containsAfter(filterOpt.DisallowedAnswerCIDRs, cidr, j) {
				return fmt.Errorf("filter %q: disallowed answer CIDR %s is specified more than once", filterOpt.Name, cidr)
			}
		}

		if idx, ok := filterNames[filterOpt.Name]; ok {
			return fmt.Errorf(`filter #%d: filter name %q is already used by filter #%d`, i, filterOpt.Name, idx)
		}
		if filterOpt.ListenPort != 0 {
			if name, ok := filterQueues[filterOpt.ListenPort]; ok {
				return fmt.Errorf(`filter %q: "listenPort" %d is already used by filter %q`, filterOpt.Name, filterOpt.ListenPort, name)
			}
		}

		filterNames[filterOpt.Name] = i
		if filterOpt.ListenPort != 0 {
			filterQueues[filterOpt.ListenPort] = filterOpt.Name
		}

	}

	return nil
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
				if !validDomainRune(r) {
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
	if err := validDomainName(dn); err != nil {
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

func validDomainName(dn string) error {
	if dn == "" {
		return errors.New("is empty")
	} else if len(dn) > 255 {
		return errors.New("exceeds 255 characters")
	}

	if dn[0] == '.' {
		return errors.New("starts with a dot")
	}

	labelLen := 0
	lastRune := rune(-1)
	for _, r := range dn {
		labelLen++

		if labelLen == 1 && r == '-' {
			return errors.New("label starts with a dash")
		}

		if r == '.' {
			if labelLen-1 > 63 {
				return errors.New("label exceeds 63 characters")
			} else if lastRune == '-' {
				return errors.New("label ends with a dash")
			} else if labelLen == 1 && lastRune == '.' {
				return errors.New("label is empty")
			}

			labelLen = 0
		} else if !validDomainRune(r) {
			return fmt.Errorf("contains illegal character %c", r)
		}

		lastRune = r
	}

	if labelLen > 63 {
		return errors.New("label exceeds 63 characters")
	} else if lastRune == '-' {
		return errors.New("label ends with a dash")
	}

	return nil
}

func validDomainRune(r rune) bool {
	if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
		return true
	}
	return false
}

func containsAfter[T comparable](s []T, v T, i int) bool {
	if i == len(s)-1 {
		return false
	}
	return slices.Contains(s[i+1:], v)
}
