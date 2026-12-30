package egresseddie

import (
	"net/netip"
	"testing"
	"time"

	"pgregory.net/rapid"
)

var genDurationPtr = rapid.Make[*time.Duration]()

func generateConfig() *rapid.Generator[Config] {
	return rapid.Custom(func(t *rapid.T) Config {
		config := Config{
			TableName: rapid.StringN(1, 16, 16).Draw(t, "tableName"),
			Options:   generateOptions().Draw(t, "global"),
		}

		upstream := rapid.SampledFrom([]string{"standard", "DoT", "DoH"}).Draw(t, "upstreamTransport")
		config.ResolveWithDoT = upstream == "DoT"
		config.ResolveWithDoH = upstream == "DoH"

		if upstream != "DoH" && rapid.Bool().Draw(t, "setResolverIP") {
			if rapid.Bool().Draw(t, "ipv6") {
				config.ResolverIP = GenIPv6Addr().Draw(t, "resolverIP").String()
			} else {
				config.ResolverIP = GenIPv4Addr().Draw(t, "resolverIP").String()
			}
		}
		if upstream == "DoH" {
			if rapid.Bool().Draw(t, "validDoHURL") {
				config.DoHURL = "https://"
				if rapid.Bool().Draw(t, "ipv6") {
					config.DoHURL += "[" + GenIPv6Addr().Draw(t, "dohIP").String() + "]"
				} else {
					config.DoHURL += GenIPv4Addr().Draw(t, "dohIP").String()
				}
				if rapid.Bool().Draw(t, "withPath") {
					config.DoHURL += "/" + rapid.String().Draw(t, "path")
				}
			} else {
				config.DoHURL = rapid.String().Draw(t, "dohURL")
			}
		}
		if upstream != "standard" {
			config.TLSServerName = GenDomainName().Draw(t, "tlsServerName")
		}
		config.MaxUpstreamRequests = rapid.Ptr(rapid.Uint(), true).Draw(t, "maxUpstreamReqs")

		numFilters := rapid.IntRange(1, 5).Draw(t, "numFilters")
		config.Filters = make([]FilterOptions, numFilters)
		for i := range numFilters {
			f := FilterOptions{
				Name:       rapid.StringN(1, 16, 16).Draw(t, "filterName"),
				ListenPort: rapid.Uint16Range(0, 100).Draw(t, "dnsQueue"),
				Options:    generateOptions().Draw(t, "options"),
			}

			numSubFilters := rapid.IntRange(1, 5).Draw(t, "numSubFilters")
			f.SubFilters = make([]SubFilterOptions, numSubFilters)
			for j := range numSubFilters {
				sf := SubFilterOptions{
					Name: rapid.StringN(1, 16, 16).Draw(t, "subFilterName"),
				}

				numAllowedDomains := rapid.IntRange(1, 5).Draw(t, "numAllowedDomains")
				sf.AllowedDomains = make([]string, numAllowedDomains)
				for j := range numAllowedDomains {
					sf.AllowedDomains[j] = GenLowerDomainName().Draw(t, "allowedDomain")
				}
				numAllowedTargets := rapid.IntRange(0, 5).Draw(t, "numAllowedTargets")
				sf.AllowedTargets = make([]string, numAllowedTargets)
				for j := range numAllowedTargets {
					sf.AllowedTargets[j] = GenLowerDomainName().Draw(t, "allowedTarget")
				}

				f.SubFilters[j] = sf
			}

			config.Filters[i] = f
		}

		return config
	})
}

func generateOptions() *rapid.Generator[Options] {
	return rapid.Custom(func(t *rapid.T) (opts Options) {
		opts.MaxInFlightRequests = rapid.Ptr(rapid.Uint(), true).Draw(t, "maxInFlightReqs")
		opts.MaxTCPConnections = rapid.Ptr(rapid.Uint(), true).Draw(t, "maxTCPConns")
		opts.MinTTL = genDurationPtr.Draw(t, "minTTL")
		opts.MaxTTL = genDurationPtr.Draw(t, "maxTTL")

		numAllowedCIDRs := rapid.IntRange(0, 5).Draw(t, "numAllowedCIDRs")
		opts.AllowedAnswerCIDRs = make([]netip.Prefix, numAllowedCIDRs)
		for j := range numAllowedCIDRs {
			if rapid.Bool().Draw(t, "ipv6") {
				opts.AllowedAnswerCIDRs[j] = GenIPv6Prefix().Draw(t, "allowedCIDR")
			} else {
				opts.AllowedAnswerCIDRs[j] = GenIPv4Prefix().Draw(t, "allowedCIDR")
			}
		}
		numDisallowedCIDRs := rapid.IntRange(0, 5).Draw(t, "numDisallowedCIDRs")
		opts.DisallowedAnswerCIDRs = make([]netip.Prefix, numDisallowedCIDRs)
		for j := range numDisallowedCIDRs {
			if rapid.Bool().Draw(t, "ipv6") {
				opts.DisallowedAnswerCIDRs[j] = GenIPv6Prefix().Draw(t, "disallowedCIDR")
			} else {
				opts.DisallowedAnswerCIDRs[j] = GenIPv4Prefix().Draw(t, "disallowedCIDR")
			}
		}

		return opts
	})
}

func TestConfigProperties(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		config := generateConfig().Draw(t, "config")
		err := checkConfig(&config)
		if err == nil {
			t.Log("after first check")
			checkConfigProperties(t, &config)
		}

		repeatErr := checkConfig(&config)
		if err == nil && repeatErr != nil {
			t.Fatal("checking valid config twice shouldn't return an error")
		}
		if err != nil && repeatErr == nil {
			t.Fatalf("checking invalid config twice returned nil error the second time")
		}
		if err == nil {
			t.Log("after second check")
			checkConfigProperties(t, &config)
		}
	})
}

func checkConfigProperties(t *rapid.T, config *Config) {
	for i, f := range config.Filters {
		if f.Name == "" {
			t.Errorf("filter #%d: name is empty", i)
		}
		if f.ListenPort == 0 {
			t.Errorf("filter %q: listenPort is 0", f.Name)
		}
		if f.MaxInFlightRequests == nil {
			t.Errorf("filter %q: maxInFlightRequests is nil", f.Name)
		}
		if f.MaxTCPConnections == nil {
			t.Errorf("filter %q: maxTCPConnections is nil", f.Name)
		}
		if f.minTTLSecs == 0 {
			t.Errorf("filter %q: minTTL is 0", f.Name)
		}
		if f.maxTTLSecs == 0 {
			t.Errorf("filter %q: maxTTL is 0", f.Name)
		}

		if len(f.SubFilters) == 0 {
			t.Errorf("filter %q: no subfilters", f.Name)
		}
		if len(f.SubFilters) > 64 {
			t.Errorf("filter %q: too many subfilters (%d)", f.Name, len(f.SubFilters))
		}

		for j, sf := range f.SubFilters {
			if sf.Name == "" && len(f.SubFilters) > 1 {
				t.Errorf("filter %q: subfilter #%d: name is empty", f.Name, j)
			}

			if len(sf.AllowedDomains) != len(sf.allowedDomainMatchers) {
				t.Errorf("filter %q: subfilter %q: allowedDomains matchers count mismatch: %d != %d", f.Name, sf.Name, len(sf.AllowedDomains), len(sf.allowedDomainMatchers))
			}
			if len(sf.AllowedTargets) != len(sf.allowedTargetMatchers) {
				t.Errorf("filter %q: subfilter %q: allowedTargets matchers count mismatch: %d != %d", f.Name, sf.Name, len(sf.AllowedTargets), len(sf.allowedTargetMatchers))
			}
		}
	}
}
