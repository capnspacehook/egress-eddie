package egresseddie

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/matryer/is"
	"pgregory.net/rapid"
)

func generateConfig() *rapid.Generator[Config] {
	return rapid.Custom(func(t *rapid.T) Config {
		config := Config{
			DNSResponseQueue: rapid.Uint16Range(0, 100).Draw(t, "dnsResponseQueue"),
			ResolveWithDoH:   rapid.Bool().Draw(t, "resolveWithDoH"),
		}
		if rapid.Bool().Draw(t, "setResolverIP") {
			if rapid.Bool().Draw(t, "validResolverIP") {
				if rapid.Bool().Draw(t, "ipv6") {
					config.ResolverIP = GenIPv6Addr().Draw(t, "resolverIP").String()
				} else {
					config.ResolverIP = GenIPv4Addr().Draw(t, "resolverIP").String()
				}
			} else {
				config.ResolverIP = rapid.String().Draw(t, "resolverIP")
			}
		}
		if rapid.Bool().Draw(t, "setDoHURL") {
			if rapid.Bool().Draw(t, "validDoHURL") {
				config.DoHURL = "https://" + GenDomainName().Draw(t, "dohHost")
				if rapid.Bool().Draw(t, "withPath") {
					config.DoHURL += "/" + rapid.String().Draw(t, "path")
				}
			} else {
				config.DoHURL = rapid.String().Draw(t, "dohURL")
			}
		}
		if rapid.Bool().Draw(t, "setDoHServerName") {
			config.DoHServerName = GenDomainName().Draw(t, "dohServerName")
		}

		numFilters := rapid.IntRange(0, 5).Draw(t, "numFilters")
		config.Filters = make([]FilterOptions, numFilters)
		for i := range numFilters {
			f := FilterOptions{
				Name:            rapid.String().Draw(t, "filterName"),
				AllowAllDomains: rapid.Bool().Draw(t, "allowAllDomains"),
				AllowAnswersFor: time.Second * time.Duration(rapid.IntRange(0, 100).Draw(t, "allowAnswersFor")),
			}
			if rapid.Bool().Draw(t, "setDNSQueue") {
				f.DNSQueue = rapid.Uint16Range(1, 100).Draw(t, "dnsQueue")
			}

			numAllowedDomains := rapid.IntRange(0, 5).Draw(t, "numAllowedDomains")
			f.AllowedDomains = make([]string, numAllowedDomains)
			for j := range numAllowedDomains {
				f.AllowedDomains[j] = GenDomainName().Draw(t, "allowedDomain")
			}
			numAllowedTargets := rapid.IntRange(0, 5).Draw(t, "numAllowedTargets")
			f.AllowedTargets = make([]string, numAllowedTargets)
			for j := range numAllowedTargets {
				f.AllowedTargets[j] = GenDomainName().Draw(t, "allowedTarget")
			}

			numAllowedCIDRs := rapid.IntRange(0, 5).Draw(t, "numAllowedCIDRs")
			f.AllowedAnswerCIDRs = make([]netip.Prefix, numAllowedCIDRs)
			for j := range numAllowedCIDRs {
				if rapid.Bool().Draw(t, "ipv6") {
					f.AllowedAnswerCIDRs[j] = GenIPv6Prefix().Draw(t, "allowedCIDR")
				} else {
					f.AllowedAnswerCIDRs[j] = GenIPv4Prefix().Draw(t, "allowedCIDR")
				}
			}
			numDisallowedCIDRs := rapid.IntRange(0, 5).Draw(t, "numDisallowedCIDRs")
			f.DisallowedAnswerCIDRs = make([]netip.Prefix, numDisallowedCIDRs)
			for j := range numDisallowedCIDRs {
				if rapid.Bool().Draw(t, "ipv6") {
					f.DisallowedAnswerCIDRs[j] = GenIPv6Prefix().Draw(t, "disallowedCIDR")
				} else {
					f.DisallowedAnswerCIDRs[j] = GenIPv4Prefix().Draw(t, "disallowedCIDR")
				}
			}

			config.Filters[i] = f
		}

		return config
	})
}

// Asserts that checking any config won't panic
func TestConfigProperties(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		config := generateConfig().Draw(t, "config")
		_ = checkConfig(&config)
	})
}

func TestValidDomainName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		domainName string
		err        string
	}{
		{
			name:       "valid",
			domainName: "domain.com",
		},
		{
			name:       "valid with dash",
			domainName: "domain-name.com",
		},
		{
			name:       "valid many labels",
			domainName: "a.b.c.d.e.f.g.domain.com",
		},
		{
			name:       "valid with dot at end",
			domainName: "domain.com.",
		},
		{
			name:       "with underscore",
			domainName: "domain_name.com",
			err:        "contains illegal character _",
		},
		{
			name:       "with symbol",
			domainName: "sub#dom.domain.com",
			err:        "contains illegal character #",
		},
		{
			name:       "with leading hyphen",
			domainName: "-sub.domain.com",
			err:        "label starts with a dash",
		},
		{
			name:       "with trailing hyphen",
			domainName: "sub-.domain.com",
			err:        "label ends with a dash",
		},
		{
			name:       "label max length",
			domainName: strings.Repeat("a", 63) + ".domain.com",
		},
		{
			name:       "too long",
			domainName: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com",
			err:        "exceeds 255 characters",
		},
		{
			name:       "label too long",
			domainName: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.domain.com",
			err:        "label exceeds 63 characters",
		},
		{
			name:       "last label too long",
			domainName: "sub.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			err:        "label exceeds 63 characters",
		},
		{
			name:       "empty label",
			domainName: "a..com",
			err:        "label is empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			is := is.New(t)

			err := validDomainName(tt.domainName)
			if tt.err == "" {
				is.NoErr(err)
			} else {
				is.True(err != nil)
				is.Equal(tt.err, err.Error())
			}
		})
	}
}
