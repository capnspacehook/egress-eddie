package egresseddie

import (
	"strings"
	"testing"

	"github.com/matryer/is"
)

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
			name:       "valid with underscore prefix label",
			domainName: "_domain.com",
		},
		{
			name:       "valid with underscore labels",
			domainName: "_ssh._tcp.domain.com",
		},
		{
			name:       "with underscore in middle of label",
			domainName: "domain_name.com",
			err:        "contains illegal character _",
		},
		{
			name:       "underscore then dash label",
			domainName: "_-domain.com",
			err:        "label has a dash after an underscore",
		},
		{
			name:       "with underscore prefix label as last label",
			domainName: "domain._com",
			err:        "last label starts with an underscore",
		},
		{
			name:       "only underscore label",
			domainName: "_.domain.com",
			err:        "label contains only an underscore",
		},
		{
			name:       "only underscore",
			domainName: "_",
			err:        "last label starts with an underscore",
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

			err := ValidDomainName(tt.domainName)
			if tt.err == "" {
				is.NoErr(err)
			} else {
				is.True(err != nil)
				is.Equal(tt.err, err.Error())
			}
		})
	}
}
