package egresseddie

import (
	"errors"
	"fmt"
	"strings"

	"codeberg.org/miekg/dns/dnsutil"
)

func ValidDomainName(dn string) error {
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

func StripPrefixLabels(domain string) (string, int) {
	if domain == "" {
		return "", 0
	}

	var numFound int
	if domain[0] != '_' {
		return domain, 0
	}

	idx, end := dnsutil.Next(domain, 0)
	if end {
		return domain, 0
	}
	numFound++

	// max number of prefixed labels for all record types we support
	// is 2, but we want to know if more than 2 prefix labels were
	// found
	for range 2 {
		if domain[idx] != '_' {
			break
		}

		i, end := dnsutil.Next(domain, idx)
		if end {
			break
		}

		idx = i
		numFound++
	}

	return domain[idx:], numFound
}

// PrepareDomainName removes a trailing dot and lowercases the domain
// name so it can be matched case-insensitively.
func PrepareDomainName(domain string) string {
	if domain == "" {
		return ""
	}
	if domain[len(domain)-1] == '.' {
		domain = domain[:len(domain)-1]
	}
	return strings.ToLower(domain)
}
