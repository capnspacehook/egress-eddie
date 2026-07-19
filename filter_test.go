package egresseddie

import (
	"strings"
	"testing"

	"github.com/capnspacehook/glob"
	"go.uber.org/zap"
	"pgregory.net/rapid"

	"github.com/capnspacehook/egress-eddie/timedcache"
)

func TestDomainAllowed(t *testing.T) {
	t.Parallel()

	rapid.Check(t, testDomainAllowed)
}

func FuzzDomainAllowed(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(testDomainAllowed))
}

func testDomainAllowed(t *rapid.T) {
	allowedDomain := GenDomainName().Draw(t, "allowedDomain")
	label := GenLabel().Draw(t, "label")

	equal := strings.EqualFold(label, allowedDomain)
	lastDotIdx := strings.LastIndexByte(allowedDomain, '.')
	var lastLabelEqual bool
	if lastDotIdx != -1 && len(allowedDomain) > lastDotIdx+1 {
		lastLabelEqual = strings.EqualFold(allowedDomain[lastDotIdx+1:], label)
	}

	lowerAllowedDomain := strings.ToLower(allowedDomain)
	matcher, err := createDomainMatcher(lowerAllowedDomain)
	if err != nil {
		t.Fatal(err)
	}
	subPattern := "*." + lowerAllowedDomain
	subMatcher, err := createDomainMatcher(subPattern)
	if err != nil {
		t.Fatal(err)
	}

	f := &filter{
		opts: &FilterOptions{
			allowedDomainMatchers: []glob.Glob{matcher, subMatcher},
		},
		logger: zap.NewNop(),

		allowedTargets: timedcache.New[string, struct{}](zap.NewNop()),
	}

	if !domainAllowed(t, f, strings.ToLower(allowedDomain)) {
		t.Fatal("lowercased allowed domain should be allowed")
	}
	if !domainAllowed(t, f, strings.ToUpper(allowedDomain)) {
		t.Fatal("uppercased allowed domain should be allowed")
	}

	if !domainAllowed(t, f, allowedDomain) {
		t.Fatal("allowed domain should be allowed")
	}
	if domainAllowed(t, f, "."+allowedDomain) {
		t.Fatal("allowed domain with leading dot should not be allowed")
	}
	newDomain := label + "." + allowedDomain
	if !domainAllowed(t, f, newDomain) {
		t.Fatal("subdomain of allowed domain should be allowed")
	}
	if !domainAllowed(t, f, strings.ToLower(newDomain)) {
		t.Fatal("lowercased subdomain of allowed domain should be allowed")
	}
	if !domainAllowed(t, f, strings.ToUpper(newDomain)) {
		t.Fatal("uppercased subdomain of allowed domain should be allowed")
	}

	if domainAllowed(t, f, label+allowedDomain) {
		t.Fatal("random string prepended to allowed domain should not be allowed")
	}
	if domainAllowed(t, f, allowedDomain+label) {
		t.Fatal("random string concatenated to allowed domain should not be allowed")
	}
	if domainAllowed(t, f, label+allowedDomain+label) {
		t.Fatal("random string surrounding allowed domain should not be allowed")
	}

	if !equal && !lastLabelEqual {
		if domainAllowed(t, f, allowedDomain+"."+label) {
			t.Fatal("random label concatenated to allowed domain should not be allowed")
		}
		if domainAllowed(t, f, label+"."+allowedDomain+"."+label) {
			t.Fatal("random label surrounding allowed domain should not be allowed")
		}
	}
	if equal && !domainAllowed(t, f, label) {
		t.Fatal("label equal to allowed domain should be allowed")
	}
}

func domainAllowed(t *rapid.T, f *filter, domain string) bool {
	t.Helper()

	ok, err := f.domainAllowed(domain)
	if err != nil {
		t.Log(err)
	}
	return ok
}

func TestStripPrefixLabels(t *testing.T) {
	t.Parallel()

	rapid.Check(t, func(t *rapid.T) {
		pd := GenPrefixedDomainName().Draw(t, "prefixedDomain")

		stripped, numLabels := stripPrefixLabels(pd.Name)
		if numLabels != pd.PrefixLabels {
			t.Errorf("numLabels mismatch: want %d, got %d", pd.PrefixLabels, numLabels)
		}
		if stripped != pd.Name[pd.PostPrefixIdx:] {
			t.Errorf("stripped name mismatch: want %q, got %q", pd.Name[pd.PostPrefixIdx:], stripped)
		}
	})
}
